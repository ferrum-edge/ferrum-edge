//! Bounded, incremental provider-usage extraction for AI response streams.
//!
//! An enforcement plugin that charges a token budget needs exactly one thing
//! from a model response: the terminal usage counters. Buffering the whole
//! response to get them destroys streaming semantics and lets a client hold an
//! unbounded number of growing buffers open (GHSA-q2r2-6r7h-f69x). This module
//! provides the alternative: a state machine that is fed the response bytes as
//! they flow past, forwards nothing, and retains only
//!
//!   * a bounded partial-unit carry buffer ([`MAX_SSE_EVENT_BYTES`] for SSE and
//!     JSON records, [`MAX_EVENT_STREAM_MESSAGE_BYTES`] for AWS event-stream
//!     framing), and
//!   * a few small scalars of accumulated usage ([`UsageAccumulator`]).
//!
//! Retention is therefore independent of stream length: a never-ending stream
//! costs one carry buffer, not one copy of the response.
//!
//! The same [`UsageAccumulator`] is used for a collected body, so a provider
//! event is interpreted identically whether the response was streamed or
//! collected, and whatever framing carried it: SSE events, newline-delimited
//! JSON records, or the elements of one JSON array.
//!
//! # Supported terminal-usage signals
//!
//! | Family | Signal |
//! |---|---|
//! | OpenAI / Mistral / Azure | root `usage` object on a chunk (`stream_options.include_usage`) |
//! | Anthropic | `message_start.message.usage.input_tokens`, `message_delta.usage.output_tokens` |
//! | Cohere v2 | `message-end` event's `delta.usage.tokens.*` |
//! | Cohere v1 | `stream-end` event's `response.meta.tokens.*`, as SSE or as `application/stream+json` records |
//! | Google Gemini / Vertex | `usageMetadata` on a `GenerateContentResponse`, as an SSE event or as an element of the JSON array sent without `alt=sse` |
//! | AWS Bedrock | `application/vnd.amazon.eventstream` framing with verified prelude and message CRC32; `amazon-bedrock-invocationMetrics` in the base64 `bytes` chunk payload, or a `ConverseStream` `metadata` event's `usage` |
//! | Hugging Face TGI | terminal `details.generated_tokens` (`/generate_stream`) |
//! | Ollama | `prompt_eval_count` and `eval_count` on the final `application/x-ndjson` record |
//!
//! Anything else is left unobserved, which the caller must treat as "no
//! authoritative usage" and resolve through its configured unmetered policy —
//! never as a charge of zero. Bedrock frames whose prelude or message CRC
//! fails verification are never admitted as usage (already-observed counters
//! from earlier valid frames are retained).
//!
//! # Output without a usage report
//!
//! Most providers report usage last, and some only when the request asks for
//! it, so a stream can deliver output that no report covers. The accumulator
//! therefore also keeps a running size estimate of the output delivered since
//! the last report that counted it (see [`UsageAccumulator::estimate_for_mode`]).

use base64::Engine;
use serde_json::Value;

use super::ai_providers::{
    AiProvider, AiTokenUsage, UsageCategories, cohere_v1_stream_end, detect_response_provider,
    detect_sse_provider, extract_response_usage,
};
use super::body_transform::is_event_stream_content_type;
use super::sse::{is_gemini_stream_frame, sse_line_end, strip_sse_boms};

/// Media type AWS Bedrock uses for `InvokeModelWithResponseStream` and
/// `ConverseStream` responses.
pub const AWS_EVENT_STREAM_MEDIA_TYPE: &str = "application/vnd.amazon.eventstream";

/// Media types whose body is a sequence of newline-delimited JSON documents.
/// Ollama streams `application/x-ndjson`, and Cohere v1 `/v1/chat` streams
/// `application/stream+json`; the others are common labels for the same framing.
const JSON_RECORD_MEDIA_TYPES: &[&str] = &[
    "application/x-ndjson",
    "application/ndjson",
    "application/jsonl",
    "application/x-jsonl",
    "application/x-jsonlines",
    "application/jsonlines",
    "application/stream+json",
];

/// Largest single line (SSE or JSON record) retained while waiting for its line
/// terminator. A longer line is discarded and the parser resynchronizes at the
/// next line terminator, so an upstream cannot turn one unterminated line into
/// unbounded gateway memory. A discarded `data` line abandons its whole event,
/// exactly like an event whose joined `data` fields exceed this cap.
pub const MAX_SSE_EVENT_BYTES: usize = 64 * 1024;

/// Largest AWS event-stream message retained whole. Larger messages are skipped
/// by length without ever being buffered; Bedrock usage frames are far smaller.
pub const MAX_EVENT_STREAM_MESSAGE_BYTES: usize = 64 * 1024;

/// Largest base64 `bytes` payload decoded out of one event-stream message.
pub const MAX_EVENT_STREAM_PAYLOAD_BYTES: usize = 64 * 1024;

/// AWS event-stream prelude: total length, headers length, prelude CRC.
const EVENT_STREAM_PRELUDE_LEN: usize = 12;
/// Trailing message CRC.
const EVENT_STREAM_MESSAGE_CRC_LEN: usize = 4;
/// Smallest structurally valid event-stream message (prelude + message CRC).
const EVENT_STREAM_MIN_MESSAGE_LEN: usize = EVENT_STREAM_PRELUDE_LEN + EVENT_STREAM_MESSAGE_CRC_LEN;

/// Longest provider-reported model name a usage observer retains or
/// publishes. The model string is backend-controlled and flows into every
/// transaction-log sink, so an oversized (or control-character-bearing) value
/// is dropped rather than copied: real model identifiers are far shorter.
pub const MAX_USAGE_MODEL_BYTES: usize = 256;

/// Whether a provider-reported model name may be retained and published:
/// non-empty, at most [`MAX_USAGE_MODEL_BYTES`] bytes, and free of control
/// characters.
pub fn is_publishable_model_name(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= MAX_USAGE_MODEL_BYTES
        && !model.chars().any(char::is_control)
}

/// Big-endian `u32` from the first four bytes of `bytes` (which must be at
/// least four long — every caller slices an already-validated prelude).
fn be_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// AWS event-stream CRC32 (ITU-T V.42 / IEEE / ZIP polynomial).
fn event_stream_crc32(bytes: &[u8]) -> u32 {
    crc32fast::hash(bytes)
}

/// True for the AWS event-stream media type (parameters tolerated).
pub fn is_aws_event_stream_content_type(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case(AWS_EVENT_STREAM_MEDIA_TYPE)
}

/// Estimate units (quarter tokens) for one billed string.
///
/// `chars / 4` is only conservative for ASCII prose. Current BPE tokenizers
/// spend roughly one token per CJK, kana, Hangul, Indic, or emoji scalar and
/// one per two Cyrillic/Greek/Arabic/Hebrew scalars, so `chars / 4` would
/// underestimate those texts three- to eight-fold. Weighting each scalar by its
/// UTF-8 width (one unit for ASCII, two for a two-byte scalar, a full token, four
/// units, for a three- or four-byte scalar) counts ASCII at `chars / 4` and errs
/// high, never low, for everything else.
pub fn text_estimate_units(text: &str) -> u64 {
    if text.is_ascii() {
        return text.len() as u64;
    }
    text.chars().fold(0_u64, |units, scalar| {
        units.saturating_add(match scalar.len_utf8() {
            1 => 1,
            2 => 2,
            _ => 4,
        })
    })
}

/// Members whose string value is text the model generated.
const OUTPUT_TEXT: &[&str] = &[
    "code",              // Gemini `executableCode`
    "completion",        // Anthropic text completions
    "content",           // OpenAI, Mistral, Ollama
    "delta",             // OpenAI Responses `response.*.delta` events
    "generated_text",    // TGI
    "generation",        // Llama on Bedrock
    "outputText",        // Titan
    "reasoning",         // OpenAI-compatible reasoning
    "reasoning_content", // OpenAI-compatible reasoning
    "refusal",           // OpenAI
    "response",          // Ollama `/api/generate`
    "text",              // every provider's text part
    "thinking",          // Anthropic, Cohere v2, Ollama
    "tool_plan",         // Cohere v2
    "transcript",        // OpenAI audio
];

/// Members that hold generated tool arguments, as text or as a JSON document.
const OUTPUT_ARGUMENTS: &[&str] = &[
    "args",         // Gemini `functionCall`
    "arguments",    // OpenAI, Cohere v2, Ollama
    "input",        // Anthropic `tool_use`, Bedrock `toolUse`, OpenAI custom tools
    "parameters",   // Cohere v1
    "partial_json", // Anthropic `input_json_delta`
];

/// Members that lead to generated output. Everything else in a response stays
/// uncounted: citations, documents, log probabilities, grounding metadata.
const OUTPUT_CARRIERS: &[&str] = &[
    "audio",
    "candidates",
    "choices",
    "content",
    "contentBlockDelta",
    "custom",
    "delta",
    "executableCode",
    "function",
    "functionCall",
    "function_call",
    "generations",
    "message",
    "output",
    "outputs",
    "parts",
    "reasoningContent",
    "reasoningText",
    "results",
    "summary",
    "thinking",
    "token",
    "toolUse",
    "tool_call_delta",
    "tool_calls",
];

/// Estimate units of the model output one event or response document delivers.
///
/// A positive list of members, so an unknown one is left out rather than
/// guessed at. The parser's own nesting limit bounds the recursion.
fn output_estimate_units(value: &Value) -> u64 {
    match value {
        Value::Array(items) => items.iter().fold(0, |units: u64, item| {
            units.saturating_add(output_estimate_units(item))
        }),
        Value::Object(members) => {
            // OpenAI Responses events repeat finished output in every event but
            // the `.delta` ones, and an audio delta is encoded sound, not text.
            if let Some(kind) = members.get("type").and_then(Value::as_str)
                && kind.starts_with("response.")
                && (!kind.ends_with(".delta") || kind.ends_with("audio.delta"))
            {
                return 0;
            }
            members.iter().fold(0, |units: u64, (name, value)| {
                let name = name.as_str();
                // The same output under a second name.
                let repeated = match name {
                    "message" => members.contains_key("delta"),
                    "generated_text" => members.contains_key("token"),
                    "reasoning_content" => members.get("reasoning").is_some_and(Value::is_string),
                    _ => false,
                };
                units.saturating_add(match value {
                    _ if repeated => 0,
                    _ if OUTPUT_ARGUMENTS.contains(&name) => generated_json_units(value),
                    Value::String(text) if OUTPUT_TEXT.contains(&name) => text_estimate_units(text),
                    Value::Array(_) | Value::Object(_) if OUTPUT_CARRIERS.contains(&name) => {
                        output_estimate_units(value)
                    }
                    _ => 0,
                })
            })
        }
        _ => 0,
    }
}

/// Estimate units of a generated JSON value: member names and string values by
/// their text, any other scalar at the width of a short literal.
fn generated_json_units(value: &Value) -> u64 {
    match value {
        Value::String(text) => text_estimate_units(text),
        Value::Null | Value::Bool(_) | Value::Number(_) => 4,
        Value::Array(items) => items.iter().fold(0, |units: u64, item| {
            units.saturating_add(generated_json_units(item))
        }),
        Value::Object(members) => members.iter().fold(0, |units: u64, (name, value)| {
            units
                .saturating_add(text_estimate_units(name))
                .saturating_add(generated_json_units(value))
        }),
    }
}

/// Accumulated provider usage counters.
///
/// Bounded size (four integers, a flag, the provider family of the first
/// observed usage, and at most one [`MAX_USAGE_MODEL_BYTES`] model name)
/// regardless of how many events the stream carried. Later explicit values
/// replace earlier ones; an absent field never erases a previously observed
/// one, because supported providers report cumulative counters and split them
/// across events (Anthropic reports input tokens on `message_start` and output
/// tokens on `message_delta`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsageAccumulator {
    prompt_tokens: Option<u64>,
    completion_tokens: Option<u64>,
    total_tokens: Option<u64>,
    observed: bool,
    /// Raw provider categories seen so far, merged field by field, so an event
    /// that restates only some categories cannot erase the others.
    categories: UsageCategories,
    /// Provider family of the first usage report that was observed.
    provider: Option<AiProvider>,
    /// First publishable provider-reported model name.
    model: Option<String>,
    /// Estimate units of the output delivered since the last report that
    /// counted output tokens.
    unreported_output_units: u64,
}

impl UsageAccumulator {
    /// Whether any authoritative provider usage counter was seen. `false` means
    /// the caller must apply its unmetered policy, not charge zero.
    pub fn observed(&self) -> bool {
        self.observed
    }

    /// The accumulated counters, observed provider, and model in the shared
    /// [`AiTokenUsage`] shape, for observers that publish individual counters
    /// rather than resolve one `count_mode`.
    pub fn token_usage(&self) -> AiTokenUsage {
        AiTokenUsage {
            prompt_tokens: self.prompt_tokens,
            completion_tokens: self.completion_tokens,
            total_tokens: self.total_tokens,
            model: self.model.clone(),
            provider: self.provider,
            categories: UsageCategories::default(),
        }
    }

    /// Mark a usage report as observed, remembering the first reporter's
    /// provider family.
    fn note_observed(&mut self, provider: Option<AiProvider>) {
        self.observed = true;
        if self.provider.is_none() {
            self.provider = provider;
        }
    }

    /// Retain the first publishable model name an event carries. The carrier
    /// follows the same event shapes the usage arms below unwrap.
    fn capture_model(&mut self, json: &Value) {
        if self.model.is_some() {
            return;
        }
        let carrier = match json.get("type").and_then(Value::as_str) {
            Some("response.completed" | "response.incomplete") => json.get("response"),
            Some("message_start") => json.get("message"),
            _ => Some(json),
        };
        let Some(carrier) = carrier else {
            return;
        };
        let Some(model) = carrier
            .get("model")
            .or_else(|| carrier.get("modelVersion"))
            .and_then(Value::as_str)
        else {
            return;
        };
        if is_publishable_model_name(model) {
            self.model = Some(model.to_string());
        }
    }

    /// These counters in the shared [`AiTokenUsage`] shape.
    ///
    /// Both resolution rules below delegate through this so the streaming and
    /// buffered halves cannot drift: `total_for_mode` and `is_complete_for_mode`
    /// together decide whether an observation may release the reserved estimate,
    /// and a second copy of either rule here would be a fail-open waiting to
    /// happen.
    fn as_usage(&self) -> AiTokenUsage {
        AiTokenUsage {
            prompt_tokens: self.prompt_tokens,
            completion_tokens: self.completion_tokens,
            total_tokens: self.total_tokens,
            model: None,
            provider: None,
            categories: UsageCategories::default(),
        }
    }

    /// Resolve the configured `count_mode` counter, or `None` when this stream
    /// never reported the selected counter.
    pub fn total_for_mode(&self, count_mode: &str) -> Option<u64> {
        self.as_usage().total_for_mode(count_mode)
    }

    /// Whether the selected counter is complete rather than a partial lower
    /// bound. A lone prompt/completion counter is authoritative for that
    /// component's mode, but not for `total_tokens`.
    pub fn is_complete_for_mode(&self, count_mode: &str) -> bool {
        self.as_usage().is_complete_for_mode(count_mode)
    }

    /// What the response cost in `count_mode`, when it delivered output that no
    /// usage report covers. `None` when the reports cover everything delivered,
    /// or when the mode does not count output.
    ///
    /// Reported counters are kept as they are and only the uncovered output is
    /// estimated, at the rate prompts are ([`text_estimate_units`]).
    /// `prompt_estimate` stands in for a prompt count that was not reported.
    pub fn estimate_for_mode(&self, count_mode: &str, prompt_estimate: u64) -> Option<u64> {
        if self.unreported_output_units == 0 || count_mode == "prompt_tokens" {
            return None;
        }
        let output = self
            .completion_tokens
            .unwrap_or(0)
            .saturating_add(self.unreported_output_units.div_ceil(4));
        if count_mode == "completion_tokens" {
            return Some(output);
        }
        // A total above its own prompt count already includes the output, even
        // if the provider does not state the two parts.
        if self.completion_tokens.is_none() && self.total_tokens > self.prompt_tokens {
            return None;
        }
        let prompt = self.prompt_tokens.unwrap_or(prompt_estimate);
        Some(prompt.saturating_add(output))
    }

    /// Record one usage report.
    pub fn record(&mut self, usage: &AiTokenUsage) {
        if usage.completion_tokens.is_some() {
            self.unreported_output_units = 0;
        }
        let has_categories = usage.categories != UsageCategories::default();
        let folded = self.categories.absorb(usage.clone());
        if has_categories {
            // The merged categories hold the whole cumulative history, so
            // their fold IS the current usage: assign it directly, `None`
            // included. A malformed, overflowing or inconsistent update then
            // clears a stale count instead of leaving it complete.
            let (prompt_invalid, completion_invalid) = self.categories.invalid_sides();
            let reported = folded.prompt_tokens.is_some()
                || folded.completion_tokens.is_some()
                || folded.total_tokens.is_some();
            if reported || prompt_invalid || completion_invalid {
                self.prompt_tokens = folded.prompt_tokens;
                self.completion_tokens = folded.completion_tokens;
                self.total_tokens = folded.total_tokens;
                self.note_observed(usage.provider);
            }
            return;
        }
        let usage = &folded;
        if usage.prompt_tokens.is_none()
            && usage.completion_tokens.is_none()
            && usage.total_tokens.is_none()
        {
            return;
        }
        if usage.prompt_tokens.is_some() {
            self.prompt_tokens = usage.prompt_tokens;
        }
        if usage.completion_tokens.is_some() {
            self.completion_tokens = usage.completion_tokens;
        }
        if usage.total_tokens.is_some() {
            self.total_tokens = usage.total_tokens;
        } else if usage.prompt_tokens.is_some() || usage.completion_tokens.is_some() {
            // Recompute only from both components; a single component never
            // synthesizes a total that `total_for_mode` would then prefer.
            self.total_tokens = match (self.prompt_tokens, self.completion_tokens) {
                (Some(prompt), Some(completion)) => prompt.checked_add(completion),
                _ => self.total_tokens,
            };
        }
        self.note_observed(usage.provider);
    }

    /// Apply one dispatched SSE event's assembled `data` payload.
    ///
    /// Per the WHATWG event-stream grammar an event may carry several `data`
    /// fields, whose values are joined with `\n` and dispatched as ONE payload.
    /// The assembled document is therefore what is parsed first: parsing each
    /// field on its own discarded a legal usage document split across two of
    /// them, so the authoritative provider counts were lost and the budget
    /// followed the pre-request heuristic estimate instead
    /// (`GHSA-pqjf-4jcj-34rp`).
    ///
    /// A provider that omits the blank line between two complete documents
    /// leaves them joined here, which is not itself valid JSON. That case falls
    /// back to parsing each line on its own so a non-conformant stream keeps
    /// exactly the accounting it had before event assembly existed.
    ///
    /// `[DONE]` and non-JSON payloads are ignored — a malformed frame in the
    /// middle of an otherwise valid stream must not discard counters already
    /// observed, and must never be charged as zero.
    pub fn apply_sse_data(&mut self, data: &str, configured: Option<AiProvider>) {
        if self.apply_sse_json(data, configured) || !data.contains('\n') {
            return;
        }
        for line in data.lines() {
            self.apply_sse_json(line, configured);
        }
    }

    /// Parse one candidate JSON payload. Returns `true` when the payload was
    /// recognized (a parsed document, the `[DONE]` sentinel, or empty), so the
    /// caller knows whether the per-line fallback above is worth attempting.
    fn apply_sse_json(&mut self, data: &str, configured: Option<AiProvider>) -> bool {
        let data = data.trim();
        if data.is_empty() || data == "[DONE]" {
            return true;
        }
        let Ok(json) = serde_json::from_str::<Value>(data) else {
            return false;
        };
        self.apply_event_json(&json, configured);
        true
    }

    /// Apply one complete response document. An explicitly configured provider
    /// selects the counters here, and detection only stands in for `auto`.
    pub fn apply_document(&mut self, json: &Value, configured: Option<AiProvider>) {
        self.capture_model(json);
        self.count_output(json);
        if let Some(provider) = configured.or_else(|| detect_response_provider(json)) {
            self.record(&extract_response_usage(json, provider));
        }
    }

    /// Apply a response body that is one JSON array. Returns whether it was a
    /// stream of provider frames.
    ///
    /// Gemini and Vertex answer `streamGenerateContent` without `alt=sse` with
    /// an array of the frames the SSE form sends one per event, so the elements
    /// fold as those events do and the last cumulative counters win. An array of
    /// one holds one response document (TGI's compatibility route). In any other
    /// array the elements are independent results. Their counters must not
    /// replace each other, so only their output is counted.
    pub fn apply_json_array(&mut self, items: &[Value], configured: Option<AiProvider>) -> bool {
        let is_frame =
            |item: &Value| is_gemini_stream_frame(item) || item.get("usageMetadata").is_some();
        if items.iter().any(is_frame) {
            for frame in items {
                self.apply_event_json(frame, configured);
            }
            return true;
        }
        if let [document] = items {
            self.apply_document(document, configured);
        } else {
            for item in items {
                self.count_output(item);
            }
        }
        false
    }

    fn count_output(&mut self, json: &Value) {
        self.unreported_output_units = self
            .unreported_output_units
            .saturating_add(output_estimate_units(json));
    }

    /// Apply one parsed provider event of a stream.
    ///
    /// Every recognized shape is checked independently rather than dispatching
    /// on a single detected provider: a stream may interleave shapes (a Bedrock
    /// chunk payload carries both `usage` and `amazon-bedrock-invocationMetrics`),
    /// and an explicitly configured `provider` must not suppress the
    /// authoritative terminal signal of the format the backend actually sent.
    pub fn apply_event_json(&mut self, json: &Value, configured: Option<AiProvider>) {
        self.capture_model(json);
        // Before any counter of the same event, which then covers it.
        self.count_output(json);
        // OpenAI Responses streaming (`response.*` events). The authoritative
        // counters ride the TERMINAL event and live under `response.usage`, not
        // root `usage`, so without this arm a completed Responses stream
        // reported no usage at all and the budget kept the pre-request estimate
        // (`GHSA-pqjf-4jcj-34rp`). Two events are terminal and usage-bearing:
        // `response.completed` and `response.incomplete` — the latter is a
        // finished response that stopped early (for example at
        // `max_output_tokens`) and still bills the tokens it reports
        // (`ai_rate_limiter-SOL-4`). Every other `response.*` event —
        // `response.created`, `response.in_progress`, `response.failed`, the
        // per-item deltas — is a progress snapshot, never a usage authority, so
        // the whole family returns here rather than falling through to the
        // generic arms below. A terminal whose usage is absent or malformed
        // records nothing usable and stays resolved by the unmetered policy.
        // Mirrors the sibling `ai_token_metrics` terminal-event handling, and
        // matches no supported provider's own event names (Anthropic uses
        // `message_*`/`content_block_*`, Cohere v2 `message-*`).
        if let Some(kind) = json.get("type").and_then(Value::as_str)
            && kind.starts_with("response.")
        {
            if matches!(kind, "response.completed" | "response.incomplete")
                && let Some(response) = json.get("response")
            {
                let provider = detect_sse_provider(response)
                    .or(configured)
                    .unwrap_or(AiProvider::OpenAi);
                self.record(&extract_response_usage(response, provider));
            }
            return;
        }

        // Root `usage` object: OpenAI / Mistral chunks with
        // `stream_options.include_usage`, Cohere v2 buffered, Bedrock Converse.
        // An explicitly empty or null `usage` (sent on every non-terminal
        // OpenAI chunk) is not a usage report.
        if json
            .get("usage")
            .and_then(Value::as_object)
            .is_some_and(|usage| !usage.is_empty())
        {
            // Prefer an unambiguous wire-shape discriminator. A configured
            // provider remains the fallback for genuinely ambiguous `usage`
            // documents, but must not suppress the authoritative format the
            // backend actually emitted (especially under the opt-in `warn`
            // policy, which would otherwise release the reservation).
            let provider = detect_sse_provider(json)
                .or(configured)
                .or_else(|| self.categories.family_provider())
                .unwrap_or(AiProvider::OpenAi);
            self.record(&extract_response_usage(json, provider));
        }
        // A present, non-null `usage` that is not an object is a malformed
        // report, not an omission: route it to invalidation under the
        // detected, configured, or previously identified provider so a stale
        // complete count cannot survive it.
        else if json
            .get("usage")
            .is_some_and(|usage| !usage.is_null() && !usage.is_object())
            && let Some(provider) = detect_sse_provider(json)
                .or(configured)
                .or_else(|| self.categories.family_provider())
        {
            self.record(&extract_response_usage(json, provider));
        }

        match json.get("type").and_then(Value::as_str) {
            // Anthropic streams its input (with prompt-cache writes and reads
            // reported beside `input_tokens`) up front, and cumulative output —
            // sometimes restating cumulative input categories — on the terminal
            // delta. Categories merge field by field in `record`.
            Some("message_start") => {
                // Only the input side is authoritative here: `output_tokens`
                // on `message_start` is an initial placeholder (commonly 1),
                // and the cumulative output arrives on `message_delta`.
                // Recording it would make an interrupted stream look complete
                // at almost no output and release the reservation.
                if let Some(message) = json.get("message") {
                    let carrier = super::ai_providers::anthropic_message_start_usage(message);
                    self.record(&extract_response_usage(&carrier, AiProvider::Anthropic));
                }
            }
            Some("message_delta") => {
                self.record(&extract_response_usage(json, AiProvider::Anthropic));
            }
            // Cohere v2 nests counts under `delta.usage.tokens.*`.
            Some("message-end") => {
                self.record(&extract_response_usage(json, AiProvider::Cohere));
            }
            _ => {}
        }

        // Google Gemini / Vertex `streamGenerateContent` emits a sequence of
        // `GenerateContentResponse` values; the ones carrying `usageMetadata`
        // are cumulative, and the last one is authoritative.
        if json.get("usageMetadata").is_some() {
            self.record(&extract_response_usage(json, AiProvider::Google));
        }

        // Hugging Face TGI `/generate_stream` terminal event.
        if json
            .get("details")
            .and_then(|details| details.get("generated_tokens"))
            .is_some()
        {
            self.record(&extract_response_usage(json, AiProvider::Tgi));
        }

        // Ollama reports its counters at the root of the final record.
        if json.get("eval_count").is_some() || json.get("prompt_eval_count").is_some() {
            self.record(&extract_response_usage(json, AiProvider::Ollama));
        }

        // Cohere v1 ends its stream with the finished response.
        if let Some(response) = cohere_v1_stream_end(json) {
            self.record(&extract_response_usage(response, AiProvider::Cohere));
        }

        // Bedrock `InvokeModelWithResponseStream` terminal chunk metrics.
        // Read independently of any native `usage` in the same event, which
        // the arms above already recorded.
        if let Some(metrics) = super::ai_providers::extract_bedrock_invocation_metrics(json) {
            self.record(&metrics);
        }
    }
}

/// Bounded assembly state for one SSE event's `data` fields.
///
/// Retention is capped by [`MAX_SSE_EVENT_BYTES`] across the WHOLE event, not
/// just per line: without that, a provider could split unbounded bytes over
/// many short, individually-legal `data` fields and grow this buffer without
/// limit. An event whose `data` exceeds the cap, whether across fields or in
/// one oversized `data` line, is abandoned and the parser resumes at the next
/// dispatch. Dropping only the oversized field would dispatch the event's
/// other fields as if they were the whole payload, which is not what a
/// conforming parser reassembles. Usage events are normally far smaller.
#[derive(Debug, Default)]
enum SseEventBuffer {
    /// No `data` field since the last dispatch.
    #[default]
    Empty,
    /// At least one `data` field, joined with `\n`. An explicitly empty field
    /// still counts, so `data:\ndata:{...}` keeps its leading newline.
    Assembling(String),
    /// The cap was exceeded; the rest of this event is discarded and its
    /// dispatch yields nothing.
    Abandoned,
}

/// Input to [`SseEventBuffer::step`].
#[derive(Debug, Clone, Copy)]
enum SseEventStep<'a> {
    /// A complete `data` field value under the line cap.
    Data(&'a str),
    /// A `data` line exceeded the line cap and was dropped unparsed.
    OversizedData,
    /// A blank line, or end of stream.
    Dispatch,
}

impl SseEventBuffer {
    /// The single transition function. Returns the payload to hand to the
    /// accumulator, which only a `Dispatch` out of `Assembling` produces.
    fn step(&mut self, step: SseEventStep<'_>) -> Option<String> {
        let (next, dispatched) = match (std::mem::take(self), step) {
            (Self::Empty, SseEventStep::Data(value)) => {
                if value.len() > MAX_SSE_EVENT_BYTES {
                    (Self::Abandoned, None)
                } else {
                    (Self::Assembling(value.to_owned()), None)
                }
            }
            (Self::Assembling(mut data), SseEventStep::Data(value)) => {
                if data.len() + 1 + value.len() > MAX_SSE_EVENT_BYTES {
                    (Self::Abandoned, None)
                } else {
                    data.push('\n');
                    data.push_str(value);
                    (Self::Assembling(data), None)
                }
            }
            (Self::Empty | Self::Assembling(_) | Self::Abandoned, SseEventStep::OversizedData)
            | (Self::Abandoned, SseEventStep::Data(_)) => (Self::Abandoned, None),
            (Self::Assembling(data), SseEventStep::Dispatch) => (Self::Empty, Some(data)),
            (Self::Empty | Self::Abandoned, SseEventStep::Dispatch) => (Self::Empty, None),
        };
        *self = next;
        dispatched
    }

    fn retained_bytes(&self) -> usize {
        match self {
            Self::Assembling(data) => data.len(),
            Self::Empty | Self::Abandoned => 0,
        }
    }
}

/// Whether a line made of `head` followed by `tail` is an SSE `data` field.
///
/// The check uses only the field name, read across both slices by logical
/// index, so an oversized line is classified without being joined, copied, or
/// retained. When `at_stream_start` is set, every leading U+FEFF is skipped
/// first. That is the shared policy [`strip_sse_boms`] applies to the first
/// line, so a BOM-prefixed first `data` field is still recognized when a BOM
/// or the name is split between the slices.
fn sse_line_is_data_field(head: &[u8], tail: &[u8], at_stream_start: bool) -> bool {
    const UTF8_BOM: &[u8] = b"\xEF\xBB\xBF";
    const DATA_FIELD: &[u8] = b"data:";
    let byte_at = |index: usize| -> Option<u8> {
        match index.checked_sub(head.len()) {
            None => head.get(index).copied(),
            Some(tail_index) => tail.get(tail_index).copied(),
        }
    };
    let starts_with_at = |offset: usize, prefix: &[u8]| {
        prefix
            .iter()
            .enumerate()
            .all(|(index, &byte)| byte_at(offset.saturating_add(index)) == Some(byte))
    };
    let mut offset = 0usize;
    if at_stream_start {
        // Each skip consumes three present bytes, so this ends within the line.
        while starts_with_at(offset, UTF8_BOM) {
            offset = offset.saturating_add(UTF8_BOM.len());
        }
    }
    starts_with_at(offset, DATA_FIELD)
}

/// Wire framing an [`UsageStreamExtractor`] should decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageStreamFormat {
    /// `text/event-stream` newline-delimited `data:` frames.
    Sse,
    /// `application/vnd.amazon.eventstream` binary message framing.
    AwsEventStream,
    /// Newline-delimited JSON documents (`application/x-ndjson`,
    /// `application/stream+json`).
    JsonRecords,
}

impl UsageStreamFormat {
    /// The framing of a streamed response of this media type, or `None` when it
    /// is not one the extractor reads.
    pub fn from_content_type(content_type: &str) -> Option<Self> {
        if is_event_stream_content_type(content_type) {
            Some(Self::Sse)
        } else if is_aws_event_stream_content_type(content_type) {
            Some(Self::AwsEventStream)
        } else {
            let media_type = content_type.split(';').next().unwrap_or("").trim();
            JSON_RECORD_MEDIA_TYPES
                .iter()
                .any(|record_type| media_type.eq_ignore_ascii_case(record_type))
                .then_some(Self::JsonRecords)
        }
    }
}

/// Usage of a collected body in one of the stream framings.
pub fn extract_collected_usage(
    format: UsageStreamFormat,
    body: &[u8],
    configured: Option<AiProvider>,
) -> UsageAccumulator {
    let mut extractor = UsageStreamExtractor::new(format, configured);
    extractor.push(body);
    extractor.finish();
    extractor.usage
}

/// Incremental terminal-usage extractor over a streaming response body.
///
/// Feed every chunk to [`push`](Self::push) in order and call
/// [`finish`](Self::finish) once at end of stream. The extractor never buffers
/// the response: peak retention is one partial unit plus the accumulator.
#[derive(Debug)]
pub struct UsageStreamExtractor {
    format: UsageStreamFormat,
    configured_provider: Option<AiProvider>,
    usage: UsageAccumulator,
    /// Partial SSE or JSON-record line, or partial AWS event-stream message.
    carry: Vec<u8>,
    /// Assembled `data` field values for the SSE event currently being built.
    event: SseEventBuffer,
    /// Remaining bytes of an oversized unit to discard without buffering.
    skip_remaining: u64,
    /// The current line exceeded the cap: discard through the next line
    /// terminator.
    resyncing: bool,
    /// The previous chunk ended with a CR, so an LF that starts the next chunk
    /// completes that CRLF instead of adding a blank line.
    after_cr: bool,
    /// No line has been applied yet, so leading BOMs are still stripped.
    at_stream_start: bool,
    /// Total length of the AWS event-stream message currently being filled.
    pending_message_len: usize,
    /// AWS event-stream framing proved structurally invalid; stop parsing. The
    /// counters observed so far are kept, but nothing further is decoded.
    desynced: bool,
}

impl UsageStreamExtractor {
    pub fn new(format: UsageStreamFormat, configured_provider: Option<AiProvider>) -> Self {
        Self {
            format,
            configured_provider,
            usage: UsageAccumulator::default(),
            carry: Vec::new(),
            event: SseEventBuffer::default(),
            skip_remaining: 0,
            resyncing: false,
            after_cr: false,
            at_stream_start: true,
            pending_message_len: 0,
            desynced: false,
        }
    }

    pub fn usage(&self) -> &UsageAccumulator {
        &self.usage
    }

    /// Bytes currently retained by the parser. Test/diagnostic accessor for the
    /// bounded-retention guarantee.
    pub fn retained_bytes(&self) -> usize {
        self.carry.len() + self.event.retained_bytes()
    }

    /// Feed the next chunk of decoded response body bytes.
    pub fn push(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        match self.format {
            UsageStreamFormat::Sse | UsageStreamFormat::JsonRecords => self.push_lines(chunk),
            UsageStreamFormat::AwsEventStream => self.push_event_stream(chunk),
        }
    }

    /// Flush any trailing partial unit at end of stream.
    ///
    /// A provider that omits the final line terminator after its terminal usage
    /// event or record must still be charged, so the line carry is applied here.
    /// An incomplete AWS event-stream message is discarded: a truncated binary
    /// frame carries no trustworthy counters.
    pub fn finish(&mut self) {
        if self.format != UsageStreamFormat::AwsEventStream {
            if !self.resyncing && !self.carry.is_empty() {
                let line = std::mem::take(&mut self.carry);
                self.apply_line(&line);
            }
            // A provider that omits the terminating blank line after its final
            // usage event must still be charged, so the event assembled so far
            // is dispatched here rather than discarded.
            self.dispatch_sse_event();
        }
        self.carry = Vec::new();
        self.after_cr = false;
        self.pending_message_len = 0;
    }

    /// Split lines on CRLF, LF, or a lone CR, mixed freely, including a CRLF
    /// split across two chunks. JSON escapes a line break inside a string, so
    /// the same rule separates JSON records.
    fn push_lines(&mut self, chunk: &[u8]) {
        let mut rest = chunk;
        // An LF that starts this chunk completes a CRLF whose CR ended the
        // previous one; it is not an extra blank line.
        if std::mem::take(&mut self.after_cr) {
            rest = rest.strip_prefix(b"\n").unwrap_or(rest);
        }
        while let Some((line_end, next)) = sse_line_end(rest) {
            // A CR that ends the chunk may be the first half of a CRLF.
            self.after_cr = next == rest.len() && next == line_end + 1 && rest[line_end] == b'\r';
            let line = &rest[..line_end];
            rest = &rest[next..];
            if self.resyncing {
                // The oversized line ends here; resume with the next one.
                self.resyncing = false;
                self.carry.clear();
                continue;
            }
            // Enforce the line cap before parsing a complete unit too. The
            // unterminated-tail check below bounds retained carry, but without
            // this check a hostile backend could place an arbitrarily large
            // terminated `data:` field in one body chunk, or complete
            // a near-cap carry with one large following segment. The former
            // would hand the whole borrowed slice to serde_json and the latter
            // would allocate their combined size, bypassing the bounded-parser
            // guarantee even though neither survives after this iteration.
            if self.carry.len().saturating_add(line.len()) > MAX_SSE_EVENT_BYTES {
                let is_data_field = sse_line_is_data_field(&self.carry, line, self.at_stream_start);
                self.discard_oversized_line(is_data_field);
                self.carry.clear();
                continue;
            }
            if self.carry.is_empty() {
                self.apply_line(line);
            } else {
                let mut merged = std::mem::take(&mut self.carry);
                merged.extend_from_slice(line);
                self.apply_line(&merged);
            }
            self.carry.clear();
        }

        if self.resyncing || rest.is_empty() {
            return;
        }
        if self.carry.len().saturating_add(rest.len()) > MAX_SSE_EVENT_BYTES {
            // Drop the oversized line entirely and resynchronize. An oversized
            // `data` line abandons its whole event.
            let is_data_field = sse_line_is_data_field(&self.carry, rest, self.at_stream_start);
            self.discard_oversized_line(is_data_field);
            self.carry = Vec::new();
            self.resyncing = true;
            return;
        }
        self.carry.extend_from_slice(rest);
    }

    /// Discard one line that exceeded the line cap without parsing it.
    ///
    /// A `data` field abandons its whole event. The line still consumes the
    /// stream start, so leading-BOM stripping never moves on to the line after
    /// it.
    fn discard_oversized_line(&mut self, is_data_field: bool) {
        self.at_stream_start = false;
        if is_data_field {
            self.event.step(SseEventStep::OversizedData);
        }
    }

    fn apply_line(&mut self, line: &[u8]) {
        match self.format {
            UsageStreamFormat::JsonRecords => self.apply_record_line(line),
            _ => self.apply_sse_line(line),
        }
    }

    /// Apply the JSON documents on one line of a record stream: normally one,
    /// but nothing stops a server from writing two without a separator. A
    /// malformed line ends there and the next one is read as usual.
    fn apply_record_line(&mut self, line: &[u8]) {
        let mut line = line;
        if std::mem::take(&mut self.at_stream_start) {
            line = line.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(line);
        }
        let records = serde_json::Deserializer::from_slice(line).into_iter::<Value>();
        for record in records.map_while(Result::ok) {
            self.usage
                .apply_event_json(&record, self.configured_provider);
        }
    }

    /// Feed one complete SSE line into event assembly.
    ///
    /// Implements the WHATWG "parsing an event stream" line rules that matter
    /// to usage accounting: a blank line DISPATCHES the event, a line starting
    /// with `:` is a comment, and a `data` field's value (with one optional
    /// leading space removed) is appended to the event's payload, joined with
    /// `\n`. Only complete events are handed to the accumulator, so a usage
    /// document a provider legally split across two `data` fields is no longer
    /// discarded (`GHSA-pqjf-4jcj-34rp`).
    fn apply_sse_line(&mut self, line: &[u8]) {
        let at_stream_start = std::mem::take(&mut self.at_stream_start);
        let Ok(line) = std::str::from_utf8(line) else {
            return;
        };
        // Leading BOMs are permitted at the very start of an event stream and
        // are not part of the first field name (the shared SSE BOM policy).
        let line = if at_stream_start {
            strip_sse_boms(line)
        } else {
            line
        };
        if line.is_empty() {
            self.dispatch_sse_event();
            return;
        }
        if line.starts_with(':') {
            return;
        }
        // SSE field names are case-sensitive per the HTML Living Standard. A
        // line with no colon at all is a field with an empty value.
        let (field, value) = match line.find(':') {
            Some(index) => {
                let value = &line[index + 1..];
                (&line[..index], value.strip_prefix(' ').unwrap_or(value))
            }
            None => (line, ""),
        };
        if field != "data" {
            return;
        }
        self.event.step(SseEventStep::Data(value));
    }

    /// Hand the assembled event payload to the accumulator and reset.
    fn dispatch_sse_event(&mut self) {
        let Some(data) = self.event.step(SseEventStep::Dispatch) else {
            return;
        };
        self.usage.apply_sse_data(&data, self.configured_provider);
    }

    fn push_event_stream(&mut self, chunk: &[u8]) {
        if self.desynced {
            return;
        }
        let mut rest = chunk;
        while !rest.is_empty() {
            if self.desynced {
                return;
            }
            if self.skip_remaining > 0 {
                let take = usize::try_from(self.skip_remaining)
                    .unwrap_or(usize::MAX)
                    .min(rest.len());
                rest = &rest[take..];
                self.skip_remaining -= take as u64;
                continue;
            }

            if self.carry.len() < EVENT_STREAM_PRELUDE_LEN {
                let take = (EVENT_STREAM_PRELUDE_LEN - self.carry.len()).min(rest.len());
                self.carry.extend_from_slice(&rest[..take]);
                rest = &rest[take..];
                if self.carry.len() < EVENT_STREAM_PRELUDE_LEN {
                    return;
                }
                if !self.begin_event_stream_message() {
                    return;
                }
                continue;
            }

            if self.pending_message_len == 0 && !self.begin_event_stream_message() {
                return;
            }

            // `carry.len() <= pending_message_len` holds on every path that
            // reaches here, but the bound is what keeps this parser's retention
            // at one message. Saturate rather than trust a non-local invariant
            // with attacker-controlled framing: an underflow would wrap to a
            // huge `take` and grow the carry past the cap.
            let remaining = self.pending_message_len.saturating_sub(self.carry.len());
            let take = remaining.min(rest.len());
            self.carry.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if self.carry.len() < self.pending_message_len {
                return;
            }
            let message = std::mem::take(&mut self.carry);
            self.pending_message_len = 0;
            self.apply_event_stream_message(&message);
        }
    }

    /// Validate the buffered prelude and decide how the message is consumed.
    ///
    /// Returns `false` when the caller must stop consuming this chunk (framing
    /// proved invalid). The prelude CRC is verified **before** any length is
    /// trusted — including before the oversized-message skip path — so a
    /// corrupted length field cannot steer retention. An oversized-but-CRC-valid
    /// message is skipped by its trusted length rather than buffered; its
    /// contents are never admitted.
    fn begin_event_stream_message(&mut self) -> bool {
        let declared_prelude_crc = be_u32(&self.carry[8..12]);
        let actual_prelude_crc = event_stream_crc32(&self.carry[0..8]);
        if declared_prelude_crc != actual_prelude_crc {
            // Corrupt prelude: lengths are untrusted. Stop cleanly without
            // guessing a resynchronization point in a length-prefixed format.
            self.desync_event_stream();
            return false;
        }

        let total = be_u32(&self.carry[0..4]) as usize;
        let headers = be_u32(&self.carry[4..8]) as usize;
        if total < EVENT_STREAM_MIN_MESSAGE_LEN || headers > total - EVENT_STREAM_MIN_MESSAGE_LEN {
            // Structurally impossible even with a matching prelude CRC. Stop
            // rather than guess; the response becomes unmetered and the
            // caller's configured policy decides.
            self.desync_event_stream();
            return false;
        }
        if total > MAX_EVENT_STREAM_MESSAGE_BYTES {
            // Length is trusted only because the prelude CRC matched. Skip the
            // rest of the message without buffering it or admitting contents.
            self.skip_remaining = (total - EVENT_STREAM_PRELUDE_LEN) as u64;
            self.carry = Vec::new();
            self.pending_message_len = 0;
            return true;
        }
        self.pending_message_len = total;
        true
    }

    fn desync_event_stream(&mut self) {
        self.desynced = true;
        self.carry = Vec::new();
        self.pending_message_len = 0;
        self.skip_remaining = 0;
    }

    fn apply_event_stream_message(&mut self, message: &[u8]) {
        if message.len() < EVENT_STREAM_MIN_MESSAGE_LEN {
            self.desync_event_stream();
            return;
        }
        let (body, crc_bytes) = message.split_at(message.len() - EVENT_STREAM_MESSAGE_CRC_LEN);
        let declared_message_crc = be_u32(crc_bytes);
        let actual_message_crc = event_stream_crc32(body);
        if declared_message_crc != actual_message_crc {
            // Final CRC mismatch: do not parse headers/payload or record usage
            // from this frame. Keep any already-observed counters and stop.
            self.desync_event_stream();
            return;
        }

        let headers = be_u32(&message[4..8]) as usize;
        let payload_start = EVENT_STREAM_PRELUDE_LEN.saturating_add(headers);
        let payload_end = message.len().saturating_sub(EVENT_STREAM_MESSAGE_CRC_LEN);
        if payload_start >= payload_end {
            return;
        }
        let Ok(payload) = serde_json::from_slice::<Value>(&message[payload_start..payload_end])
        else {
            return;
        };

        // `ConverseStream` events carry the usage document directly.
        self.usage
            .apply_event_json(&payload, self.configured_provider);

        // `InvokeModelWithResponseStream` wraps the model-native chunk as
        // base64 under `bytes`. Decode bounded, then apply the inner document.
        let Some(encoded) = payload.get("bytes").and_then(Value::as_str) else {
            return;
        };
        // 4 base64 characters encode 3 bytes; refuse before allocating.
        if encoded.len() / 4 * 3 > MAX_EVENT_STREAM_PAYLOAD_BYTES {
            return;
        }
        let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
            return;
        };
        let Ok(inner) = serde_json::from_slice::<Value>(&decoded) else {
            return;
        };
        self.usage
            .apply_event_json(&inner, self.configured_provider);
    }
}
