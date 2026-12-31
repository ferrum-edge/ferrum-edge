//! AI Response Guard Plugin
//!
//! Validates and filters HTTP LLM response content before it reaches the client.
//! Complements `ai_prompt_shield` (which guards inputs) by providing output-side
//! guardrails including PII detection in responses, keyword/phrase blocklists,
//! and response format validation.
//!
//! Built-in PII patterns: SSN, credit card (Luhn-confirmed), email, US phone,
//! API keys, AWS keys, IPv4/IPv6 addresses, and IBAN (shared with
//! ai_prompt_shield and ai_transcript_audit). An instance `allowlist` excuses
//! exact values or whole-match patterns from PII findings.
//!
//! Actions: reject (return error to client), redact (replace matches with placeholders),
//! or warn (record `ai_response_guard_*` metadata and pass through; no response
//! header is added). Content rules govern successful (2xx) responses; the size
//! bound applies to every buffered status, and a `redact` transform may still
//! rewrite a buffered non-2xx body it can parse.
//!
//! Native gRPC responses are inspected only for methods an operator explicitly
//! enrolled under the `grpc` config block. Enrolled methods are decoded against
//! a compiled `FileDescriptorSet`, scanned, and — for `redact` — re-encoded and
//! re-verified before delivery. Everything the contract cannot cover safely
//! (unknown compression, malformed or oversized framing, unknown protobuf
//! fields, an unresolvable descriptor, a residual match after redaction) fails
//! closed for enforcing actions. Methods that were never enrolled are never
//! inspected opportunistically and never forced onto the buffered path.

use crate::config::config_pattern::{self, PatternSet};
use crate::fips::approved::Sha256;
use async_trait::async_trait;
use flate2::bufread::GzDecoder;
use flate2::write::GzEncoder;
use prost::Message as _;
use prost_reflect::{
    DescriptorPool, DynamicMessage, Kind, MapKey, MessageDescriptor, ReflectMessage,
    Value as ProtobufValue,
};
use regex::{Regex, RegexSet};
use serde_json::Value;
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::io::{Read as _, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::debug;

use crate::plugins::utils::log_sampling::warn_sampled;

use super::utils::ai_message_shapes::{
    ContextValue, one_or_many, one_or_many_mut, rewrite_gemini_tool_json, rewrite_tool_output,
    tool_output_contents, visit_gemini_tool_json, visit_tool_output,
};
use super::utils::ai_response_shapes::{
    CONTENT_PART_TEXT_MEMBERS, MessageField, OutputItemField, RecordTextAssembler,
    ResponsesEventField, answer_parts, carries_unread_text, cited_answer_parts_mut,
    cohere_v1_event_type, embedded_response_document, embedded_response_document_mut,
    is_json_records_media_type, parse_json_records, part_annotations, response_error_message,
    response_error_message_mut, stream_error_message, stream_error_message_mut, stream_frame_array,
    visit_annotation_texts, visit_annotation_texts_mut, visit_assistant_messages,
    visit_assistant_messages_mut, visit_block_citations, visit_block_citations_mut,
    visit_candidate_sources, visit_candidate_sources_mut, visit_message_fields,
    visit_message_fields_mut, visit_output_item_fields, visit_output_item_fields_mut,
    visit_responses_event_fields, visit_responses_event_fields_mut, visit_tool_descriptions,
    visit_tool_descriptions_mut, visit_tool_result_strings, visit_tool_result_strings_mut,
};
use super::utils::body_transform::is_json_content_type;
use super::utils::grpc_method::resolve_grpc_method_path;
use super::utils::json_escape::escape_json_string;
use super::utils::sse::{
    AnthropicEvent, SseEventName, SseReassembler, SseTextKind, is_cohere_v2_stream_frame,
    is_responses_text_delta, is_responses_tool_input_delta, is_text_event_stream_media_type,
    is_tgi_stream_frame, original_response_is_event_stream, parse_sse_data_frames_checked,
    split_sse_line_terminator, sse_data_payloads_are_ambiguous, sse_lines_inclusive,
    strip_sse_boms,
};
use super::utils::synthetic_response::{
    request_method_omits_response_body, synthetic_response_omits_body,
};
use super::{Plugin, PluginResult, RequestContext};

static NEXT_RESPONSE_GUARD_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

/// JSON object keys that are structural metadata (IDs, timestamps, model
/// names, roles, etc.). In `ScanMode::All` a scalar held directly by one of
/// them at the root of a response body or SSE event is neither redacted nor
/// detected (issue #7129): detection, redaction, and the residual re-scan all
/// see the same view, so a Unix-seconds `created` that happens to match
/// `phone_us` cannot make `reject` / `warn` fire on every completion.
const STRUCTURAL_KEY_COUNT: usize = 17;
const STRUCTURAL_KEYS: [&str; STRUCTURAL_KEY_COUNT] = [
    "id",
    "object",
    "created",
    "model",
    "role",
    "type",
    "index",
    "finish_reason",
    "stop_reason",
    "logprobs",
    "system_fingerprint",
    "usage",
    "input_tokens",
    "output_tokens",
    "prompt_tokens",
    "completion_tokens",
    "total_tokens",
];

const CONFIG_KEYS: &[&str] = &[
    "action",
    "pii_patterns",
    "custom_pii_patterns",
    "blocked_phrases",
    "blocked_patterns",
    "scan_fields",
    "redaction_placeholder",
    "max_scan_bytes",
    "require_json",
    "required_fields",
    "max_completion_length",
    "allowlist",
    "grpc",
];

/// Closed key set for the `allowlist` config block.
const ALLOWLIST_CONFIG_KEYS: &[&str] = &["values", "patterns"];

/// Hard ceiling on `allowlist.values` entries.
const MAX_ALLOWLIST_VALUES: usize = 1024;

/// Upper bound on one `allowlist.values` entry, in UTF-8 bytes.
const MAX_ALLOWLIST_VALUE_BYTES: usize = 1024;

/// Hard ceiling on `allowlist.patterns` entries (each is compiled into the
/// allowlist `RegexSet`).
const MAX_ALLOWLIST_PATTERNS: usize = 256;

/// Closed key set for the `grpc` config block.
pub const AI_RESPONSE_GUARD_GRPC_CONFIG_KEYS: &[&str] = &[
    "descriptor_path",
    "methods",
    "max_message_bytes",
    "max_messages",
];

/// Closed key set for one `grpc.methods` entry.
pub const AI_RESPONSE_GUARD_GRPC_METHOD_KEYS: &[&str] = &["response_type", "text_fields"];

/// Default per-message decoded/decompressed ceiling for one gRPC frame.
const DEFAULT_GRPC_MAX_MESSAGE_BYTES: usize = 1_048_576;

/// Default ceiling on the number of length-prefixed frames one buffered gRPC
/// response may carry. Server-streaming responses above this are uninspectable
/// rather than silently partially inspected.
const DEFAULT_GRPC_MAX_MESSAGES: usize = 64;

/// Deployment hard maximum for `grpc.max_message_bytes` (64 MiB), equal to the
/// `max_scan_bytes` ceiling.
///
/// The aggregate decoded-payload budget (`max_scan_bytes`, itself capped at
/// [`MAX_SCAN_BYTES_CEILING`]) already refuses any response whose decoded bytes
/// exceed it, so a per-message ceiling above that can never produce an
/// inspection; it could only authorize a larger declared frame length.
pub const HARD_MAX_GRPC_MAX_MESSAGE_BYTES: usize = MAX_SCAN_BYTES_CEILING;

/// Deployment hard maximum for `grpc.max_messages` (1024 frames), 16x the
/// default of 64 — the same bound `ai_transcript_audit` enforces.
///
/// The decoded-byte scan budget bounds decoded PAYLOAD, not frame COUNT: a body
/// of legal zero-length 5-byte frames consumes no decoded-byte budget at all, so
/// an operator-configured `max_messages` in the millions would let a response
/// drive an equally large `Vec` of frames and per-frame walk. 1024 frames keeps
/// real server-streaming inspection practical while bounding that vector.
pub const HARD_MAX_GRPC_MAX_MESSAGES: usize = 1_024;

/// Recursion depth ceiling for the protobuf message walk.
const GRPC_MAX_MESSAGE_DEPTH: usize = 32;

/// Total value-node ceiling for one protobuf message walk.
const GRPC_MAX_MESSAGE_NODES: usize = 50_000;

/// Hard ceiling on `max_scan_bytes`. The value bounds the governed buffered
/// response (and the aggregate decoded native-gRPC payload) that this plugin
/// regex-scans and may rewrite synchronously, so it must not be an arbitrary
/// operator integer.
const MAX_SCAN_BYTES_CEILING: usize = 64 * 1024 * 1024;

/// Hard ceiling on the entries in each of `custom_pii_patterns` and
/// `blocked_patterns`. Every entry is compiled into its own `Regex` and into
/// the shared detection `RegexSet`, so the count is a construction-cost bound.
const MAX_CUSTOM_PATTERNS: usize = 256;

/// Hard ceiling on `blocked_phrases` entries (each becomes a compiled regex).
const MAX_BLOCKED_PHRASES: usize = 1024;

/// Upper bound on one custom pattern `name`, in characters. The name is
/// substituted into `redaction_placeholder` and echoed in metadata and reject
/// bodies, so it is bounded before any match can multiply it. Same bound as
/// `ai_prompt_shield`.
const MAX_CUSTOM_PATTERN_NAME_CHARS: usize = 128;

/// Upper bound on the RENDERED per-pattern placeholder (template with `{type}`
/// substituted). Every match re-emits it, so the rendered form is what has to
/// stay bounded. Same bound as `ai_prompt_shield`.
const MAX_REDACTION_PLACEHOLDER_BYTES: usize = 512;

/// How much larger than the scanned body one structured redaction pass may make
/// the strings it rewrites, in net growth. Same allowance as `ai_prompt_shield`.
const REDACTION_OUTPUT_EXPANSION_FACTOR: usize = 4;

/// Floor for the growth allowance so tiny bodies still admit ordinary
/// placeholder expansion.
const MIN_REDACTION_OUTPUT_GROWTH_BYTES: usize = 64 * 1024;

/// Absolute ceiling on the growth allowance, independent of `max_scan_bytes`.
const MAX_REDACTION_OUTPUT_GROWTH_BYTES: usize = 64 * 1024 * 1024;

const RESPONSE_VALIDATORS: &[&str] = &[
    "etag",
    "last-modified",
    "content-digest",
    "repr-digest",
    "digest",
    "content-md5",
];

/// Action to take when guarded content is detected in the response.
#[derive(Debug, Clone, PartialEq, Eq)]
enum GuardAction {
    Reject,
    Redact,
    Warn,
}

/// A named regex pattern for content detection.
#[derive(Debug)]
struct ContentPattern {
    name: String,
    regex: Regex,
    /// Pre-rendered redaction placeholder for this pattern, with `{type}`
    /// already substituted with `name`. Built once at config-load time so
    /// `redact_text` does not re-render the template per pattern per call.
    placeholder: String,
    /// Built-in post-match validator (the `credit_card` Luhn checksum). A
    /// regex match it refuses is not a finding: it is neither detected nor
    /// redacted, and it is not residual content.
    validator: Option<fn(&str) -> bool>,
    /// Whether the instance `allowlist` applies. True for built-in and custom
    /// PII patterns; blocked phrases and blocked patterns are never excused.
    allowlistable: bool,
}

impl ContentPattern {
    /// Whether one regex match of this pattern is a finding. Every detector,
    /// redactor, and residual re-scan asks this same question, so a match the
    /// guard declines to report is also one it never rewrites and never
    /// treats as residual.
    fn counts(&self, matched: &str, allowlist: &PiiAllowlist) -> bool {
        if self.validator.is_some_and(|valid| !valid(matched)) {
            return false;
        }
        !(self.allowlistable && allowlist.allows(matched))
    }

    /// Whether a regex match must be confirmed by [`Self::counts`] before it
    /// is reported. False on the common path, where any match is a finding.
    fn needs_confirmation(&self, allowlist: &PiiAllowlist) -> bool {
        self.validator.is_some() || (self.allowlistable && !allowlist.is_empty())
    }
}

/// Operator `allowlist`: exact matched values and whole-match regexes that are
/// never PII findings (for example a public support address, or a
/// card-shaped order-number family).
///
/// Compared against the COMPLETE matched text of a PII pattern — an allowed
/// value embedded in a longer match does not excuse that match. Applies only to
/// `pii_patterns` and `custom_pii_patterns`.
#[derive(Debug, Default)]
struct PiiAllowlist {
    values: HashSet<String>,
    /// Each operator pattern anchored as `^(?:…)$`.
    patterns: Option<RegexSet>,
}

impl PiiAllowlist {
    fn is_empty(&self) -> bool {
        self.values.is_empty() && self.patterns.is_none()
    }

    fn allows(&self, matched: &str) -> bool {
        self.values.contains(matched)
            || self
                .patterns
                .as_ref()
                .is_some_and(|patterns| patterns.is_match(matched))
    }
}

/// Parse the optional closed `allowlist` block.
fn parse_allowlist(config: &Value) -> Result<PiiAllowlist, String> {
    let Some(block) = config.get("allowlist") else {
        return Ok(PiiAllowlist::default());
    };
    if !block.is_object() {
        return Err("ai_response_guard: `allowlist` must be an object".to_string());
    }
    block.as_object().map_or(Ok(()), |object| {
        crate::util::unknown_keys::reject_unknown_keys(
            object,
            "allowlist",
            ALLOWLIST_CONFIG_KEYS,
            "ai_response_guard: `allowlist`: ",
        )
    })?;
    let mut allowlist = PiiAllowlist::default();
    if let Some(values) = block.get("values") {
        let Some(values) = values.as_array() else {
            return Err("ai_response_guard: `allowlist.values` must be an array".to_string());
        };
        if values.len() > MAX_ALLOWLIST_VALUES {
            return Err(format!(
                "ai_response_guard: `allowlist.values` must have at most {MAX_ALLOWLIST_VALUES} entries"
            ));
        }
        for (idx, value) in values.iter().enumerate() {
            let Some(value) = value.as_str() else {
                return Err(format!(
                    "ai_response_guard: `allowlist.values[{idx}]` must be a string"
                ));
            };
            if value.is_empty() || value.len() > MAX_ALLOWLIST_VALUE_BYTES {
                return Err(format!(
                    "ai_response_guard: `allowlist.values[{idx}]` must be 1 to {MAX_ALLOWLIST_VALUE_BYTES} UTF-8 bytes"
                ));
            }
            allowlist.values.insert(value.to_string());
        }
    }
    if let Some(patterns) = block.get("patterns") {
        let Some(patterns) = patterns.as_array() else {
            return Err("ai_response_guard: `allowlist.patterns` must be an array".to_string());
        };
        if patterns.len() > MAX_ALLOWLIST_PATTERNS {
            return Err(format!(
                "ai_response_guard: `allowlist.patterns` must have at most {MAX_ALLOWLIST_PATTERNS} entries"
            ));
        }
        let mut anchored = Vec::with_capacity(patterns.len());
        for (idx, pattern) in patterns.iter().enumerate() {
            let Some(pattern) = pattern.as_str().filter(|pattern| !pattern.is_empty()) else {
                return Err(format!(
                    "ai_response_guard: `allowlist.patterns[{idx}]` must be a non-empty string"
                ));
            };
            // Parse the operator text on its own first, so it cannot close the
            // anchoring group (`a)|(b`) and turn a whole-match rule into a
            // substring rule.
            let source = format!("^(?:{pattern})$");
            if config_pattern::check(pattern).is_err() || config_pattern::check(&source).is_err() {
                return Err(format!(
                    "ai_response_guard: `allowlist.patterns[{idx}]` is invalid or too complex"
                ));
            }
            anchored.push(source);
        }
        if !anchored.is_empty() {
            allowlist.patterns = Some(config_pattern::compile_set(&anchored).map_err(|_| {
                "ai_response_guard: `allowlist.patterns` set is invalid or too complex".to_string()
            })?);
        }
    }
    Ok(allowlist)
}

/// Aggregate output/work allowance for one structured redaction pass over one
/// response body, shared by every string scalar the pass rewrites.
///
/// The whole-body text path is bounded by a ceiling-bounded sink; the structured
/// JSON / SSE / gRPC paths rewrite one scalar at a time, and without a shared
/// allowance a placeholder-expanding pattern set could grow every scalar of a
/// bounded body (sequential passes compound) before the final serialization
/// bound ever applies. Interior mutability because the redactors are reached
/// through `&self` walkers; a budget lives entirely inside one synchronous call
/// and never crosses an `.await`.
struct RedactionBudget {
    /// Remaining net growth, in bytes, that this pass may still produce.
    remaining: Cell<usize>,
    /// The allowance this budget started with, so callers can account the
    /// growth actually charged against a live-capacity ledger (#6657).
    initial: usize,
    /// Set once the pass has failed. Every later rewrite is skipped and the
    /// caller discards the partially rewritten document.
    exhausted: Cell<bool>,
}

impl RedactionBudget {
    /// Allowance for a `body_len`-byte response whose rewritten candidate must
    /// fit the `ceiling` window reserved for it: growth is capped at a small
    /// multiple of the body (64 KiB floor, 64 MiB ceiling) AND at the room the
    /// window leaves above the body, so a structured candidate can never be
    /// built larger than the window that covers it.
    fn for_response(body_len: usize, ceiling: usize) -> Self {
        let limit = body_len
            .saturating_mul(REDACTION_OUTPUT_EXPANSION_FACTOR)
            .clamp(
                MIN_REDACTION_OUTPUT_GROWTH_BYTES,
                MAX_REDACTION_OUTPUT_GROWTH_BYTES,
            )
            .min(ceiling.saturating_sub(body_len));
        Self {
            remaining: Cell::new(limit),
            initial: limit,
            exhausted: Cell::new(false),
        }
    }

    /// Net growth charged so far, in serialized bytes.
    fn charged_growth(&self) -> usize {
        self.initial.saturating_sub(self.remaining.get())
    }

    fn is_exhausted(&self) -> bool {
        self.exhausted.get()
    }

    fn fail(&self) {
        self.exhausted.set(true);
    }

    fn charge_growth(&self, bytes: usize) -> bool {
        match self.remaining.get().checked_sub(bytes) {
            Some(left) => {
                self.remaining.set(left);
                true
            }
            None => {
                self.fail();
                false
            }
        }
    }
}

/// One live-capacity ledger for a structured verification/redaction pass
/// (issue #6657).
///
/// The growth allowance ([`RedactionBudget`]) bounds how much larger the
/// rewritten document may become, and each serializer is ceiling-bounded on
/// its own — but the verification copies (the cloned document tree, the
/// placeholder-stripping scratch, the residual-scan serialization, the final
/// serialization) used to be accounted independently, so the peak was a small
/// constant multiple of the retained ceiling rather than the single window
/// the budget module documents. This ledger charges every one of those
/// allocations, in serialized-byte units (the units every other bound here
/// uses), BEFORE it is made: an allocation that does not fit the room left
/// by the allocations still live is refused, and the caller fails closed.
struct LiveCapacityLedger {
    ceiling: usize,
    live: usize,
}

impl LiveCapacityLedger {
    fn new(ceiling: usize) -> Self {
        Self { ceiling, live: 0 }
    }

    /// Room left for the next allocation.
    fn room(&self) -> usize {
        self.ceiling.saturating_sub(self.live)
    }

    /// Charge `capacity` resident bytes. False (nothing charged) when they do
    /// not fit beside what is already live.
    fn try_charge(&mut self, capacity: usize) -> bool {
        match self.live.checked_add(capacity) {
            Some(live) if live <= self.ceiling => {
                self.live = live;
                true
            }
            _ => false,
        }
    }

    /// Re-state the live total after an in-place phase (document redaction)
    /// changed the size of an already-charged allocation. False when the new
    /// total no longer fits.
    fn restate(&mut self, live: usize) -> bool {
        if live > self.ceiling {
            return false;
        }
        self.live = live;
        true
    }
}

/// Append `value` to `output` while the buffer's CAPACITY stays within `room`.
///
/// Growth is reserved explicitly (doubling, capped at `room`) rather than left
/// to `push_str`, whose geometric growth could allocate past the bound before
/// any length check sees it. Shared with `ai_prompt_shield`.
pub(crate) fn push_within_capacity(output: &mut String, value: &str, room: usize) -> bool {
    let Some(needed) = output.len().checked_add(value.len()) else {
        return false;
    };
    if needed > room {
        return false;
    }
    if needed > output.capacity() {
        let target = output.capacity().saturating_mul(2).max(needed).min(room);
        if output.try_reserve_exact(target - output.len()).is_err() || output.capacity() > room {
            return false;
        }
    }
    output.push_str(value);
    true
}

/// Sequential literal replacement under a live-capacity bound, where each pass
/// carries a context `T` and only matches `admit(&context, matched_text)`
/// accepts are replaced; the rest are copied through verbatim.
///
/// Every pass reads the previous pass's output while writing the next one, so
/// two buffers are live at once: the new buffer may only use `limit` minus the
/// capacity of the still-resident intermediate (the borrowed input text is
/// already charged by its owner). Replacement is literal (the
/// `regex::NoExpand` contract). A zero-width match is refused whether or not
/// it would be admitted: admission rejects patterns that match the empty
/// string, but a contextual assertion (`\b`) can still produce an empty span
/// beside non-empty input. `None` is a refusal; the returned string is
/// compacted to its length so no amplified intermediate capacity is retained.
/// `ai_prompt_shield` keeps the same allocation contract in its own variant,
/// which also bounds match-walk work.
fn replace_sequentially_bounded_admitting<'p, T>(
    text: &str,
    passes: impl Iterator<Item = (&'p Regex, &'p str, T)>,
    limit: usize,
    admit: impl Fn(&T, &str) -> bool,
) -> Option<String> {
    let mut current: Option<String> = None;
    for (regex, placeholder, context) in passes {
        let replaced = {
            let input: &str = current.as_deref().unwrap_or(text);
            let mut matches = regex.find_iter(input).filter(|matched| {
                matched.start() == matched.end() || admit(&context, matched.as_str())
            });
            let Some(first_match) = matches.next() else {
                continue;
            };
            let room = limit.checked_sub(current.as_ref().map_or(0, String::capacity))?;
            let mut replaced = String::new();
            replaced.try_reserve_exact(input.len().min(room)).ok()?;
            let mut cursor = 0usize;
            for matched in std::iter::once(first_match).chain(matches) {
                if matched.start() == matched.end() {
                    return None;
                }
                if !push_within_capacity(&mut replaced, &input[cursor..matched.start()], room)
                    || !push_within_capacity(&mut replaced, placeholder, room)
                {
                    return None;
                }
                cursor = matched.end();
            }
            if !push_within_capacity(&mut replaced, &input[cursor..], room) {
                return None;
            }
            replaced
        };
        current = Some(replaced);
    }
    let mut result = current.unwrap_or_else(|| text.to_string());
    result.shrink_to_fit();
    Some(result)
}

/// Bytes `text` occupies once JSON-escaped inside a string literal (quotes
/// excluded). Redaction output is serialized into JSON documents and SSE
/// frames, where a placeholder of control characters can grow six-fold, so the
/// growth allowance is charged on this measure rather than on decoded length.
pub(crate) fn json_escaped_len(text: &str) -> usize {
    text.bytes().fold(0usize, |len, byte| {
        len.saturating_add(match byte {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 2,
            0x00..=0x1f => 6,
            _ => 1,
        })
    })
}

/// Sequentially replace every pattern's matches in ONE string scalar with that
/// pattern's pre-rendered placeholder, under `budget`.
///
/// Live allocations are bounded by what the shared allowance can still pay for
/// (see [`replace_sequentially_bounded_admitting`]), and only net growth of the
/// JSON-escaped form is charged, so a non-expanding redaction spends nothing.
/// On refusal the ORIGINAL text is returned and the budget is marked failed.
/// Every caller re-verifies its candidate (or checks the budget) and fails
/// closed, so an unrewritten match can never be delivered as "redacted".
fn redact_scalar_bounded<'p>(
    text: &str,
    patterns: impl Iterator<Item = &'p ContentPattern>,
    allowlist: &PiiAllowlist,
    budget: &RedactionBudget,
) -> String {
    if budget.is_exhausted() {
        return text.to_string();
    }
    let limit = text.len().saturating_add(budget.remaining.get());
    let Some(result) = replace_sequentially_bounded_admitting(
        text,
        patterns.map(|pattern| (&pattern.regex, pattern.placeholder.as_str(), pattern)),
        limit,
        |pattern, matched| pattern.counts(matched, allowlist),
    ) else {
        budget.fail();
        return text.to_string();
    };
    // JSON and SSE output is escaped, protobuf output is raw UTF-8: charge
    // whichever representation grew more, so neither can outrun the allowance.
    let raw_growth = result.len().saturating_sub(text.len());
    let escaped_growth = json_escaped_len(&result).saturating_sub(json_escaped_len(text));
    let growth = raw_growth.max(escaped_growth);
    if growth > 0 && !budget.charge_growth(growth) {
        return text.to_string();
    }
    result
}

/// Refuse a repeated built-in pattern name before any regex is compiled.
pub(crate) fn reject_duplicate_names(
    names: &[String],
    plugin: &str,
    field: &str,
) -> Result<(), String> {
    let mut seen = HashSet::with_capacity(names.len());
    for (idx, name) in names.iter().enumerate() {
        if !seen.insert(name.as_str()) {
            return Err(format!(
                "{plugin}: `{field}[{idx}]` repeats built-in pattern {name:?}"
            ));
        }
    }
    Ok(())
}

/// Render one pattern's redaction placeholder and bound the RESULT (a template
/// may repeat `{type}`).
fn render_placeholder(template: &str, name: &str) -> Result<String, String> {
    let placeholder = template.replace("{type}", name);
    if placeholder.len() > MAX_REDACTION_PLACEHOLDER_BYTES {
        return Err(format!(
            "ai_response_guard: `redaction_placeholder` rendered for pattern {name:?} must be <= {MAX_REDACTION_PLACEHOLDER_BYTES} UTF-8 bytes"
        ));
    }
    Ok(placeholder)
}

/// Bound a custom pattern name (characters, matching the published `maxLength`).
fn check_custom_pattern_name(list_field: &str, idx: usize, name: &str) -> Result<(), String> {
    if name.chars().count() > MAX_CUSTOM_PATTERN_NAME_CHARS {
        return Err(format!(
            "ai_response_guard: `{list_field}[{idx}].name` must be at most {MAX_CUSTOM_PATTERN_NAME_CHARS} characters"
        ));
    }
    Ok(())
}

/// Outcome of rewriting a buffered SSE body.
enum SseRewrite {
    Rewritten(Vec<u8>),
    /// Nothing detectable, or nothing the rewriter addresses.
    Unchanged,
    /// The rewrite was refused (ceiling, growth allowance, zero-width match,
    /// non-UTF-8). Never discharge this as a no-op.
    Refused,
}

/// How to scan the response body.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ScanMode {
    /// Only scan supported client-visible completion and tool-call fields.
    Content,
    /// Scan the entire response body as text.
    All,
}

/// The texts read out of one stream.
struct StreamTexts {
    /// The completion texts, then what the tools the provider ran returned.
    texts: Vec<String>,
    /// How many of `texts`, from the front, are completion texts.
    completion_texts: usize,
    /// Whether `texts` covers everything a client reads from the stream.
    fully_reassembled: bool,
}

/// What [`AiResponseGuard::extract_record_texts`] read from a record stream.
struct RecordTexts {
    /// Where in the collected texts those beside the completion start.
    side_start: usize,
    /// Whether the texts cover everything a client reads from the stream.
    fully_reassembled: bool,
}

pub struct AiResponseGuard {
    instance_id: u64,
    action: GuardAction,
    pii_patterns: Vec<ContentPattern>,
    blocked_phrases: Vec<ContentPattern>,
    /// All patterns (PII + blocked phrases) compiled into a single DFA for
    /// O(text_len) detection regardless of pattern count. Indices align with
    /// `pii_patterns ++ blocked_phrases`.
    detection_set: RegexSet,
    /// Total count of detection patterns (pii_patterns.len() + blocked_phrases.len()).
    /// Cached so we can short-circuit when no detection patterns are configured.
    detection_pattern_count: usize,
    scan_mode: ScanMode,
    max_scan_bytes: usize,
    /// True when action is Redact — enables transform_response_body.
    needs_body_transform: bool,
    /// Optional: require response to be valid JSON.
    require_json: bool,
    /// Optional: required top-level JSON fields.
    required_fields: Vec<String>,
    /// Maximum allowed completion length in characters (0 = unlimited).
    max_completion_length: usize,
    /// Operator exceptions for PII findings (see [`PiiAllowlist`]).
    allowlist: PiiAllowlist,
    /// True when some pattern's regex matches must be confirmed per match
    /// (a built-in validator, or an allowlist that applies to it). False keeps
    /// detection on the single `RegexSet` pass.
    match_filtering: bool,
    /// Native-gRPC inspection contract. `None` when the operator did not
    /// configure a `grpc` block, which keeps every gRPC response outside this
    /// plugin's scope (no buffering vote, no inspection, no transform).
    grpc: Option<GrpcInspection>,
}

/// One enrolled gRPC method's response inspection contract, after the
/// descriptor pool resolved it.
struct GrpcMethodInspection {
    descriptor: MessageDescriptor,
    /// Pre-split dotted field paths. `None` means "every string field,
    /// recursively" (bounded by the walk budgets).
    text_fields: Option<Vec<Vec<String>>>,
}

/// Runtime view of the `grpc` config block.
struct GrpcInspection {
    /// Resolved per-method contracts. Empty when the descriptor dependency is
    /// unavailable on this node.
    methods: HashMap<String, GrpcMethodInspection>,
    /// Every method path the operator enrolled, independent of whether the
    /// descriptor file could be read. Enrollment is what makes a response
    /// governed, so a missing descriptor fails closed instead of silently
    /// un-enrolling the method.
    enrolled_methods: HashSet<String>,
    max_message_bytes: usize,
    max_messages: usize,
    dependency_unavailable: bool,
}

impl GrpcInspection {
    fn enrolls(&self, method_path: &str) -> bool {
        self.enrolled_methods.contains(method_path)
    }

    fn method(&self, method_path: &str) -> Option<&GrpcMethodInspection> {
        self.methods.get(method_path)
    }
}

/// Config-shape view of the `grpc` block, before descriptor resolution.
struct GrpcMethodShape {
    response_type: String,
    text_fields: Option<Vec<Vec<String>>>,
}

struct GrpcShape {
    descriptor_path: String,
    methods: HashMap<String, GrpcMethodShape>,
    max_message_bytes: usize,
    max_messages: usize,
}

/// Whether a constructor may open node-local descriptor files.
#[derive(Clone, Copy)]
enum DescriptorLoadMode {
    /// Runtime construction on a data-plane node: read the descriptor.
    Runtime,
    /// Admin / CP admission: validate the config shape only.
    ShapeOnly,
}

/// Built-in PII pattern definitions (shared with ai_prompt_shield and
/// ai_transcript_audit via [`crate::plugins::utils::ai_pii`]).
fn builtin_pii_pattern(name: &str) -> Option<&'static str> {
    crate::plugins::utils::ai_pii::builtin_pii_pattern(name)
}

impl AiResponseGuard {
    pub fn new(config: &Value) -> Result<Self, String> {
        Self::new_inner(config, DescriptorLoadMode::Runtime)
    }

    /// Validate configuration shape without opening node-local descriptor
    /// files. Mode-aware file dependency validation is performed separately by
    /// `GatewayConfig::validate_plugin_file_dependencies`.
    pub fn validate_config(config: &Value) -> Result<(), String> {
        Self::new_shape_only(config).map(|_| ())
    }

    /// Build an instance from configuration shape alone. The gRPC enrollment
    /// set — which is what drives buffering and fail-closed behavior — comes
    /// from the config shape, not from the descriptor file.
    pub fn new_shape_only(config: &Value) -> Result<Self, String> {
        Self::new_inner(config, DescriptorLoadMode::ShapeOnly)
    }

    fn new_inner(config: &Value, descriptor_mode: DescriptorLoadMode) -> Result<Self, String> {
        if !config.is_object() {
            return Err("ai_response_guard: config must be an object".to_string());
        }
        config.as_object().map_or(Ok(()), |object| {
            crate::util::unknown_keys::reject_unknown_keys(
                object,
                "config",
                CONFIG_KEYS,
                "ai_response_guard: `config`: ",
            )
        })?;

        let action = match optional_string(config, "action")?.unwrap_or("reject") {
            "reject" => GuardAction::Reject,
            "redact" => GuardAction::Redact,
            "warn" => GuardAction::Warn,
            other => {
                return Err(format!(
                    "ai_response_guard: `action` must be one of `reject`, `redact`, or `warn`, got {other:?}"
                ));
            }
        };

        let scan_mode = match optional_string(config, "scan_fields")?.unwrap_or("content") {
            "content" => ScanMode::Content,
            "all" => ScanMode::All,
            other => {
                return Err(format!(
                    "ai_response_guard: `scan_fields` must be one of `content` or `all`, got {other:?}"
                ));
            }
        };

        let redaction_template = optional_string(config, "redaction_placeholder")?
            .unwrap_or("[REDACTED:{type}]")
            .to_string();

        let max_scan_bytes =
            optional_positive_usize(config, "max_scan_bytes")?.unwrap_or(1_048_576);
        if max_scan_bytes > MAX_SCAN_BYTES_CEILING {
            return Err(format!(
                "ai_response_guard: `max_scan_bytes` must be at most {MAX_SCAN_BYTES_CEILING}"
            ));
        }

        // Build PII pattern list
        let pii_pattern_names: Vec<String> =
            optional_string_vec(config, "pii_patterns")?.unwrap_or_default();

        // Refuse duplicates before anything is compiled: with unknown names
        // already fatal, this bounds the list by the built-in catalog, so a
        // config repeating one name cannot compile thousands of regexes.
        reject_duplicate_names(&pii_pattern_names, "ai_response_guard", "pii_patterns")?;

        let mut pii_patterns: Vec<ContentPattern> = Vec::new();

        for name in &pii_pattern_names {
            if let Some(regex_str) = builtin_pii_pattern(name) {
                match config_pattern::compile_builtin(regex_str) {
                    Ok(regex) => {
                        let full_name = format!("pii:{}", name);
                        let placeholder = render_placeholder(&redaction_template, &full_name)?;
                        pii_patterns.push(ContentPattern {
                            name: full_name,
                            regex,
                            placeholder,
                            validator: crate::plugins::utils::ai_pii::builtin_pii_validator(name),
                            allowlistable: true,
                        });
                    }
                    Err(_) => {
                        // Built-in pattern failures are fatal so the operator
                        // is alerted instead of silently losing detection
                        // coverage. Symmetric with custom-pattern handling.
                        return Err(format!(
                            "ai_response_guard: `pii_patterns` built-in pattern {name:?} is invalid or too complex"
                        ));
                    }
                }
            } else {
                return Err(format!(
                    "ai_response_guard: `pii_patterns` unknown built-in PII pattern {:?}",
                    name,
                ));
            }
        }

        // Add custom PII patterns
        if let Some(custom) = optional_array(config, "custom_pii_patterns")? {
            if custom.len() > MAX_CUSTOM_PATTERNS {
                return Err(format!(
                    "ai_response_guard: `custom_pii_patterns` must have at most {MAX_CUSTOM_PATTERNS} entries"
                ));
            }
            for (idx, entry) in custom.iter().enumerate() {
                if !entry.is_object() {
                    return Err(format!(
                        "ai_response_guard: `custom_pii_patterns[{idx}]` must be an object"
                    ));
                }
                entry.as_object().map_or(Ok(()), |object| {
                    crate::util::unknown_keys::reject_unknown_keys(
                        object,
                        &format!("custom_pii_patterns[{idx}]"),
                        &["name", "regex"],
                        &format!("ai_response_guard: `custom_pii_patterns[{idx}]`: "),
                    )
                })?;
                let name = required_non_empty_string(entry, "custom_pii_patterns", idx, "name")?;
                check_custom_pattern_name("custom_pii_patterns", idx, name)?;
                let regex_str =
                    required_non_empty_string(entry, "custom_pii_patterns", idx, "regex")?;
                match config_pattern::compile(regex_str) {
                    Ok(regex) => {
                        // A pattern that matches the empty string inserts its
                        // placeholder at every position (redact) or matches
                        // every response (reject). Refuse it at admission,
                        // exactly like `ai_prompt_shield`.
                        if regex.is_match("") {
                            return Err(format!(
                                "ai_response_guard: `custom_pii_patterns[{idx}].regex` must not match the empty string (zero-width redaction is rejected)"
                            ));
                        }
                        let full_name = format!("pii:{}", name);
                        let placeholder = render_placeholder(&redaction_template, &full_name)?;
                        pii_patterns.push(ContentPattern {
                            name: full_name,
                            regex,
                            placeholder,
                            validator: None,
                            allowlistable: true,
                        });
                    }
                    Err(_) => {
                        return Err(format!(
                            "ai_response_guard: `custom_pii_patterns[{idx}].regex` is invalid or too complex"
                        ));
                    }
                }
            }
        }

        // Build blocked phrases list
        let mut blocked_phrases: Vec<ContentPattern> = Vec::new();
        if let Some(phrases) = optional_string_vec(config, "blocked_phrases")? {
            if phrases.len() > MAX_BLOCKED_PHRASES {
                return Err(format!(
                    "ai_response_guard: `blocked_phrases` must have at most {MAX_BLOCKED_PHRASES} entries"
                ));
            }
            for (i, phrase) in phrases.iter().enumerate() {
                let phrase_str = phrase.as_str();
                if phrase_str.is_empty() {
                    return Err(format!(
                        "ai_response_guard: `blocked_phrases[{i}]` must not be empty"
                    ));
                }
                // Treat as case-insensitive literal match
                let escaped = regex::escape(phrase_str);
                match config_pattern::compile(&format!("(?i){}", escaped)) {
                    Ok(regex) => {
                        // Never derive a public identifier from the literal: the
                        // identifier appears in placeholders, metadata, logs,
                        // and reject bodies. Position is stable within a config
                        // and reveals no configured secret phrase.
                        let name = format!("blocked_phrase:{i}");
                        let placeholder = render_placeholder(&redaction_template, &name)?;
                        blocked_phrases.push(ContentPattern {
                            name,
                            regex,
                            placeholder,
                            validator: None,
                            allowlistable: false,
                        });
                    }
                    Err(_) => {
                        return Err(format!(
                            "ai_response_guard: `blocked_phrases[{i}]` is too complex"
                        ));
                    }
                }
            }
        }

        // Build blocked regex patterns
        if let Some(patterns) = optional_array(config, "blocked_patterns")? {
            if patterns.len() > MAX_CUSTOM_PATTERNS {
                return Err(format!(
                    "ai_response_guard: `blocked_patterns` must have at most {MAX_CUSTOM_PATTERNS} entries"
                ));
            }
            for (idx, entry) in patterns.iter().enumerate() {
                if !entry.is_object() {
                    return Err(format!(
                        "ai_response_guard: `blocked_patterns[{idx}]` must be an object"
                    ));
                }
                entry.as_object().map_or(Ok(()), |object| {
                    crate::util::unknown_keys::reject_unknown_keys(
                        object,
                        &format!("blocked_patterns[{idx}]"),
                        &["name", "regex"],
                        &format!("ai_response_guard: `blocked_patterns[{idx}]`: "),
                    )
                })?;
                let name = required_non_empty_string(entry, "blocked_patterns", idx, "name")?;
                check_custom_pattern_name("blocked_patterns", idx, name)?;
                let regex_str = required_non_empty_string(entry, "blocked_patterns", idx, "regex")?;
                match config_pattern::compile(regex_str) {
                    Ok(regex) => {
                        if regex.is_match("") {
                            return Err(format!(
                                "ai_response_guard: `blocked_patterns[{idx}].regex` must not match the empty string (zero-width redaction is rejected)"
                            ));
                        }
                        let placeholder = render_placeholder(&redaction_template, name)?;
                        blocked_phrases.push(ContentPattern {
                            name: name.to_string(),
                            regex,
                            placeholder,
                            validator: None,
                            allowlistable: false,
                        });
                    }
                    Err(_) => {
                        return Err(format!(
                            "ai_response_guard: `blocked_patterns[{idx}].regex` is invalid or too complex"
                        ));
                    }
                }
            }
        }

        let require_json = optional_bool(config, "require_json")?.unwrap_or(false);

        let required_fields: Vec<String> =
            optional_string_vec(config, "required_fields")?.unwrap_or_default();
        for (idx, field) in required_fields.iter().enumerate() {
            if field.is_empty() {
                return Err(format!(
                    "ai_response_guard: `required_fields[{idx}]` must not be empty"
                ));
            }
        }

        let max_completion_length = optional_usize(config, "max_completion_length")?.unwrap_or(0);

        let allowlist = parse_allowlist(config)?;

        let grpc = load_grpc_inspection(config, descriptor_mode)?;
        if grpc.is_some() {
            // `require_json` / `required_fields` describe a JSON document
            // model that a protobuf message can never satisfy. Accepting the
            // combination would leave one of the two response families
            // unenforced without the operator ever being told.
            if require_json {
                return Err(
                    "ai_response_guard: `require_json` is JSON-only and cannot be combined with `grpc`"
                        .to_string(),
                );
            }
            if !required_fields.is_empty() {
                return Err(
                    "ai_response_guard: `required_fields` is JSON-only and cannot be combined with `grpc`"
                        .to_string(),
                );
            }
            if pii_patterns.is_empty() && blocked_phrases.is_empty() && max_completion_length == 0 {
                return Err(
                    "ai_response_guard: `grpc` requires at least one detection pattern, blocked phrase, or `max_completion_length`"
                        .to_string(),
                );
            }
        }

        let has_validation_rules = !pii_patterns.is_empty()
            || !blocked_phrases.is_empty()
            || require_json
            || !required_fields.is_empty()
            || max_completion_length > 0;

        if !has_validation_rules {
            return Err(
                "ai_response_guard: no patterns, phrases, or validation rules configured — plugin will have no effect"
                    .to_string(),
            );
        }

        let needs_body_transform = action == GuardAction::Redact
            && (!pii_patterns.is_empty() || !blocked_phrases.is_empty());

        // Build a single combined RegexSet for O(text_len) detection.
        // Patterns are already validated above (each compiled successfully
        // as an individual Regex), so RegexSet construction cannot fail
        // for syntax — but we still propagate any error defensively.
        let detection_pattern_count = pii_patterns.len() + blocked_phrases.len();
        let match_filtering = pii_patterns
            .iter()
            .chain(blocked_phrases.iter())
            .any(|pattern| pattern.needs_confirmation(&allowlist));
        let detection_sources: Vec<&str> = pii_patterns
            .iter()
            .chain(blocked_phrases.iter())
            .map(|p| p.regex.as_str())
            .collect();
        // The built-ins come first, one source each.
        let detection_set = PatternSet::new(&detection_sources)
            .builtin(&vec![true; pii_pattern_names.len()])
            .compile()
            .map_err(|_| {
            "ai_response_guard: `pii_patterns` / `custom_pii_patterns` / `blocked_phrases` / `blocked_patterns` detection set is invalid or too complex"
                .to_string()
        })?;

        Ok(Self {
            instance_id: NEXT_RESPONSE_GUARD_INSTANCE_ID.fetch_add(1, Ordering::Relaxed),
            action,
            pii_patterns,
            blocked_phrases,
            detection_set,
            detection_pattern_count,
            scan_mode,
            max_scan_bytes,
            needs_body_transform,
            require_json,
            required_fields,
            max_completion_length,
            allowlist,
            match_filtering,
            grpc,
        })
    }

    /// Look up the pattern name at the given combined-index position
    /// (`pii_patterns ++ blocked_phrases`).
    fn pattern_name(&self, idx: usize) -> Option<&str> {
        self.pattern_at(idx).map(|pattern| pattern.name.as_str())
    }

    /// The pattern at a combined-index position (`pii_patterns ++
    /// blocked_phrases`), which is the `detection_set` index.
    fn pattern_at(&self, idx: usize) -> Option<&ContentPattern> {
        let pii_len = self.pii_patterns.len();
        if idx < pii_len {
            self.pii_patterns.get(idx)
        } else {
            self.blocked_phrases.get(idx - pii_len)
        }
    }

    /// Mark in `hit` every pattern that has at least one FINDING in `text`.
    ///
    /// The `RegexSet` pass is the whole decision unless a matched pattern needs
    /// per-match confirmation (a built-in validator or an applicable
    /// allowlist); only then is that one pattern's regex re-run to look for a
    /// match that [`ContentPattern::counts`] accepts.
    fn mark_hits(&self, text: &str, hit: &mut [bool]) {
        for idx in self.detection_set.matches(text).into_iter() {
            let Some(slot) = hit.get_mut(idx) else {
                continue;
            };
            if *slot {
                continue;
            }
            *slot = match self.pattern_at(idx) {
                Some(pattern)
                    if self.match_filtering && pattern.needs_confirmation(&self.allowlist) =>
                {
                    self.pattern_has_finding(pattern, text)
                }
                Some(_) => true,
                None => false,
            };
        }
    }

    /// Whether `text` carries at least one finding of any pattern — the
    /// residual question. Same confirmation rule as [`Self::mark_hits`].
    fn has_finding(&self, text: &str) -> bool {
        if !self.match_filtering {
            return self.detection_set.is_match(text);
        }
        self.detection_set
            .matches(text)
            .into_iter()
            .any(|idx| match self.pattern_at(idx) {
                Some(pattern) if pattern.needs_confirmation(&self.allowlist) => {
                    self.pattern_has_finding(pattern, text)
                }
                Some(_) => true,
                None => false,
            })
    }

    fn pattern_has_finding(&self, pattern: &ContentPattern, text: &str) -> bool {
        pattern
            .regex
            .find_iter(text)
            .any(|matched| pattern.counts(matched.as_str(), &self.allowlist))
    }

    /// Extract client-visible or executable completion text from supported AI
    /// response families.
    ///
    /// Adjacent text-bearing parts of one content array (and adjacent
    /// Anthropic text blocks / Gemini parts) are joined into one fragment, so
    /// detection and length enforcement see the logical completion the client
    /// renders rather than each part in isolation. Tool/function `arguments`
    /// contribute both the raw string and its decoded JSON tokens; a tool
    /// document that arrives already decoded (an Anthropic `tool_use` block's
    /// `input`, a Gemini `functionCall`'s `args`) contributes its decoded
    /// tokens the same way.
    ///
    /// A document that is one JSON array of stream frames (Gemini
    /// `streamGenerateContent` without `alt=sse`) contributes every frame's own
    /// texts plus the texts a client assembles across frames, so a value split
    /// between two frames is seen whole.
    fn extract_completion_texts<'a>(&self, json: &'a Value) -> Vec<Cow<'a, str>> {
        let mut texts = Vec::new();
        match stream_frame_array(json) {
            Some(frames) => {
                self.extract_record_texts(frames, &mut texts);
            }
            None => {
                collect_document_texts(json, &mut texts);
                collect_side_texts(json, &mut texts);
            }
        }
        texts
    }

    /// Collect the completion texts of a stream delivered as JSON records: each
    /// record read as a document of its own, then the texts assembled across
    /// records, and last the texts beside the completion.
    fn extract_record_texts<'a>(
        &self,
        records: &'a [Value],
        texts: &mut Vec<Cow<'a, str>>,
    ) -> RecordTexts {
        for record in records {
            collect_document_texts(record, texts);
        }
        // Array frames and records carry no SSE `event:` line.
        let assembled = self.extract_sse_completion_texts_checked(records, &[]);
        let side_start = texts.len().saturating_add(assembled.completion_texts);
        texts.extend(assembled.texts.into_iter().map(Cow::Owned));
        RecordTexts {
            side_start,
            fully_reassembled: assembled.fully_reassembled,
        }
    }

    /// Detect content matches against all patterns. Returns names of detected matches.
    /// Uses a single `RegexSet` DFA pass per text fragment, O(text_len)
    /// regardless of pattern count.
    ///
    /// Generic over `AsRef<str>` so callers can pass borrowed `&str` slices
    /// (`ScanMode::Content`) or `Cow<str>` text (`ScanMode::All`, which must
    /// collect stringified JSON numbers that have no backing `&str`).
    fn detect_matches<S: AsRef<str>>(&self, texts: &[S]) -> Vec<String> {
        if self.detection_pattern_count == 0 {
            return Vec::new();
        }
        let mut hit = vec![false; self.detection_pattern_count];
        for text in texts {
            self.mark_hits(text.as_ref(), &mut hit);
        }
        let mut detected = Vec::new();
        for (idx, &h) in hit.iter().enumerate() {
            if h && let Some(name) = self.pattern_name(idx) {
                detected.push(name.to_string());
            }
        }
        detected
    }

    /// `ScanMode::All` JSON detection: the union of two passes over the body.
    ///
    /// 1. Decoded walker (`collect_decoded_json_strings`): scans each JSON token
    ///    after serde has resolved `\uXXXX` and other escapes, so escaped PII in
    ///    string values, object keys, and numeric scalars is caught exactly as
    ///    the client will see it (issue #1720).
    /// 2. Raw-body pass: runs the `RegexSet` over the serialized response bytes.
    ///    The original all-mode scan was raw-only, and three coverage cases
    ///    depend on it: operator custom `blocked_patterns` that span JSON context
    ///    (e.g. `"role"\s*:\s*"tool"`), which testing key and value as separate
    ///    tokens never reconstructs; numeric/scalar shapes serialized only in the
    ///    raw bytes; and duplicate object members, whose overwritten value is
    ///    dropped from the parsed `Value` but is still delivered to the client.
    ///
    /// Unioning the two only ever *adds* detections, so this strictly hardens
    /// all-mode coverage. `raw` may be `None` when the serialized bytes are not
    /// valid UTF-8 (the body still parsed via `from_slice`), in which case only
    /// the decoded pass runs.
    ///
    /// Both passes exclude top-level structural scalar values, the carve-out
    /// redaction and the residual re-scan apply (issue #7129): the decoded
    /// pass skips them (their keys are still scanned) and the raw pass runs
    /// over the body with those value bytes masked. The masked copy is built
    /// only when the unmasked raw pass hit something, so a clean body pays no
    /// copy; a body whose root cannot be walked keeps the unmasked hits (fail
    /// closed).
    ///
    /// Accepted trade-off: because pass 1 evaluates each decoded value in
    /// isolation, an *anchored* custom `blocked_pattern` (e.g. `^done$`) that an
    /// operator authored against the whole serialized body will additionally fire
    /// on a lone scalar value (`{"finish_reason":"done"}`). This is intentional
    /// and load-bearing for `ScanMode::All`: the decoded per-value pass is exactly
    /// what closes the escaped-PII gap (#1720) — a value encoded as `done`
    /// must be caught after decoding — so restricting custom patterns to
    /// whole-body-only would reopen that bypass for them. Operators who need
    /// strictly whole-body matching can keep the anchor and rely on raw-pass
    /// semantics in `ScanMode::Content`, or write the pattern to include the JSON
    /// context (`"finish_reason"\s*:\s*"done"`) so the lone token does not match.
    fn detect_matches_in_decoded_json(&self, json: &Value, raw: Option<&str>) -> Vec<String> {
        if self.detection_pattern_count == 0 {
            return Vec::new();
        }
        let mut hit = vec![false; self.detection_pattern_count];
        // Pass 1: decoded tokens, plus decoded tool/function-argument tokens
        // so scan-all keeps parity with content mode on nested JSON escapes.
        let mut texts: Vec<Cow<'_, str>> = Vec::new();
        collect_decoded_json_strings_outside_structural(json, &mut texts);
        collect_decoded_argument_tokens(json, &mut texts);
        // A JSON array of stream frames holds a value split between two frames
        // in neither string; only the assembled text does.
        if let Some(frames) = stream_frame_array(json) {
            self.extract_record_texts(frames, &mut texts);
        }
        for text in &texts {
            self.mark_hits(text.as_ref(), &mut hit);
        }
        // Pass 2: raw serialized body (cross-token / contextual / duplicate-key).
        if let Some(raw) = raw {
            self.mark_raw_hits_outside_structural(raw, &mut hit, |raw| {
                mask_json_top_level_structural_scalars(raw, json)
            });
        }
        let mut detected = Vec::new();
        for (idx, &h) in hit.iter().enumerate() {
            if h && let Some(name) = self.pattern_name(idx) {
                detected.push(name.to_string());
            }
        }
        detected
    }

    /// Raw/contextual detection pass over `raw` with top-level structural
    /// scalar values masked by `mask` (the residual re-scan's view). The
    /// unmasked body is scanned first; only when it hit a pattern is the
    /// masked copy built and scanned instead, so the common clean body costs
    /// no copy. When `mask` cannot walk the body the unmasked hits stand.
    fn mark_raw_hits_outside_structural(
        &self,
        raw: &str,
        hit: &mut [bool],
        mask: impl FnOnce(&str) -> Option<String>,
    ) {
        let mut raw_hit = vec![false; hit.len()];
        self.mark_hits(raw, &mut raw_hit);
        if raw_hit.iter().any(|&h| h)
            && let Some(masked) = mask(raw)
        {
            raw_hit.fill(false);
            self.mark_hits(&masked, &mut raw_hit);
        }
        for (slot, raw_slot) in hit.iter_mut().zip(raw_hit) {
            *slot |= raw_slot;
        }
    }

    /// `ScanMode::All` SSE detection: the union of decoded parsed frames and a
    /// raw-body pass.
    ///
    /// `parse_sse_data_frames_checked` silently drops `data:` payloads that are
    /// not JSON (a plain `data: user@example.com` frame, or malformed JSON), so
    /// scanning only the parsed frames would let blocked content in unparseable
    /// SSE data bypass scan-all policies. Running the `RegexSet` over the raw
    /// body too restores the original whole-body coverage for those payloads,
    /// while the decoded-frame pass adds `\uXXXX`-escaped detection (issue
    /// #1720). `raw` is `None` only when the body is not valid UTF-8.
    ///
    /// `events` carries the SSE `event:` name of each frame, in the same order,
    /// so an Anthropic stream whose frames declare the discriminator only on
    /// the event line still reassembles here. Without it the reassembled pass
    /// would silently see nothing on such a stream while the caller's
    /// fully-reassembled check reported success — a match split across
    /// `text_delta` fragments would then be delivered (issue #4901).
    fn detect_matches_in_decoded_sse_frames(
        &self,
        frames: &[Value],
        events: &[Option<SseEventName>],
        raw: Option<&str>,
    ) -> Vec<String> {
        if self.detection_pattern_count == 0 {
            return Vec::new();
        }
        let mut hit = vec![false; self.detection_pattern_count];
        let mut texts: Vec<Cow<'_, str>> = Vec::new();
        for frame in frames {
            collect_decoded_json_strings_outside_structural(frame, &mut texts);
            collect_decoded_argument_tokens(frame, &mut texts);
        }
        for text in &texts {
            self.mark_hits(text.as_ref(), &mut hit);
        }
        // Scan the coherent client-visible/executable stream as well as each
        // decoded frame. In particular, Responses API argument deltas are a
        // serialized JSON document that may span events; only reassembly can
        // expose JSON escapes such as `\u0040` to the detector.
        let accumulated = self
            .extract_sse_completion_texts_checked(frames, events)
            .texts;
        for text in &accumulated {
            self.mark_hits(text, &mut hit);
        }
        if let Some(raw) = raw {
            self.mark_raw_hits_outside_structural(
                raw,
                &mut hit,
                mask_sse_top_level_structural_scalars,
            );
        }
        let mut detected = Vec::new();
        for (idx, &h) in hit.iter().enumerate() {
            if h && let Some(name) = self.pattern_name(idx) {
                detected.push(name.to_string());
            }
        }
        detected
    }

    /// Replace all pattern matches in one string scalar with the redaction
    /// placeholder, charged against `budget` (see [`redact_scalar_bounded`]).
    /// Placeholders are pre-rendered at construction time, so there is no
    /// template formatting on the hot path, and replacement is literal.
    fn redact_text(&self, text: &str, budget: &RedactionBudget) -> String {
        redact_scalar_bounded(
            text,
            self.pii_patterns.iter().chain(self.blocked_phrases.iter()),
            &self.allowlist,
            budget,
        )
    }

    /// [`Self::redact_text`] for a WHOLE client-visible replacement body, written
    /// through ceiling-bounded sinks.
    ///
    /// `redact_text` is fine for one JSON string or one protobuf field — those are
    /// scalars of an already-charged document. It is not fine for a plain-text or
    /// unparseable-JSON response body, where its output IS the replacement: a
    /// placeholder-expanding pattern set would materialise the complete expanded
    /// `String` and only then be measured (GHSA-pwcm-6rh8-f2gh).
    ///
    /// The pattern passes stay SEQUENTIAL — pass `n+1` reads pass `n`'s output,
    /// exactly as `redact_text` does, because a placeholder rendered by one
    /// pattern may legitimately be rewritten by a later one. Two buffers are
    /// therefore live at once, so they share ONE ceiling: each pass writes under
    /// the room its still-live input leaves. That keeps this producer's transient
    /// scratch inside a single retained ceiling, which is what makes the module's
    /// two-ceiling peak (old body + one window) true for this path as well.
    ///
    /// `None` means a pass was refused; the caller leaves the response unchanged,
    /// the same outcome an over-ceiling final document already had.
    fn redact_text_bounded(&self, text: &str, ceiling: usize) -> Option<Vec<u8>> {
        use crate::proxy::response_buffer_budget::{BoundedResponseBodySink, bounded_vec_from};

        let mut current: Option<Vec<u8>> = None;
        for pattern in self.pii_patterns.iter().chain(self.blocked_phrases.iter()) {
            // Pass 1 reads the already-charged response body, so the whole
            // ceiling is available to it; later passes read a scratch buffer that
            // is still resident, so only the remainder is. Charge CAPACITY, not
            // length: geometric growth leaves slack above `len()`, and that
            // slack is still resident inside the covering window
            // (GHSA-pwcm-6rh8-f2gh). `checked_sub` fails closed on underflow /
            // saturation when a prior pass somehow retained more than the
            // shared ceiling.
            let room = match current.as_ref() {
                Some(buffer) => ceiling.checked_sub(buffer.capacity())?,
                None => ceiling,
            };
            let mut sink = BoundedResponseBodySink::with_ceiling(room);
            {
                let input: &str = match current.as_deref() {
                    // Every pass writes UTF-8 (matches land on character
                    // boundaries and placeholders are `str`), so this cannot
                    // fail; it is checked rather than assumed.
                    Some(bytes) => std::str::from_utf8(bytes).ok()?,
                    None => text,
                };
                if !write_pattern_replaced(
                    &mut sink,
                    &pattern.regex,
                    pattern.placeholder.as_str(),
                    input,
                    |matched| pattern.counts(matched, &self.allowlist),
                ) {
                    return None;
                }
            }
            current = Some(sink.finish()?);
        }
        // No configured pattern: the redactor is the identity, exactly as
        // `redact_text` is, and the caller's unchanged-comparison handles it.
        match current {
            Some(redacted) => Some(redacted),
            None => bounded_vec_from(text.as_bytes(), ceiling),
        }
    }

    /// Remove every rendered redaction placeholder from `text`.
    ///
    /// The residual re-scan (`redact_leaves_residual`) runs the detection
    /// `RegexSet` over the body *after* redaction. Placeholders embed the
    /// pattern identity — e.g. the default template makes a blocked phrase
    /// render as `[REDACTED:blocked_phrase:0]`, and PII/custom names render as
    /// `[REDACTED:pii:ssn]` / `[REDACTED:<custom name>]`. Those
    /// marker strings can themselves match a configured expression (for
    /// example, a custom name can coincide with its own regex), making a
    /// fully-redactable body look like it still carries residual content and
    /// forcing a false 502.
    /// Stripping the placeholders before the residual scan looks only at the
    /// bytes that will actually be delivered, not at text the redactor itself
    /// wrote. Placeholders are fixed strings rendered at construction, so this
    /// is a plain substring removal with no regex on the hot path.
    /// Strip the redactor's own placeholder markers under a live-capacity bound:
    /// sequential removal may keep two scratch buffers live, so their
    /// capacities share `room` (the input itself is the caller's charge and
    /// is not counted again). `None` when the cleaned text cannot be built
    /// inside `room` — callers fail closed rather than materialize it.
    fn strip_known_placeholders_bounded<'a>(
        &self,
        text: &'a [u8],
        room: usize,
    ) -> Option<std::borrow::Cow<'a, [u8]>> {
        use crate::proxy::response_buffer_budget::BoundedResponseBodySink;

        let mut current: Option<Vec<u8>> = None;
        for pattern in self.pii_patterns.iter().chain(self.blocked_phrases.iter()) {
            let input = std::str::from_utf8(current.as_deref().unwrap_or(text)).ok()?;
            if pattern.placeholder.is_empty() || !input.contains(pattern.placeholder.as_str()) {
                continue;
            }
            let sink_ceiling = room.checked_sub(current.as_ref().map_or(0, Vec::capacity))?;
            let mut sink = BoundedResponseBodySink::with_ceiling(sink_ceiling);
            let mut last = 0;
            for (start, matched) in input.match_indices(pattern.placeholder.as_str()) {
                if !sink.push(&input.as_bytes()[last..start]) {
                    return None;
                }
                last = start + matched.len();
            }
            if !sink.push(&input.as_bytes()[last..]) {
                return None;
            }
            current = Some(sink.finish()?);
        }
        Some(match current {
            Some(cleaned) => std::borrow::Cow::Owned(cleaned),
            None => std::borrow::Cow::Borrowed(text),
        })
    }

    /// Whether `text` still matches detection after the redactor's own
    /// placeholder markers are stripped under `room`. `None` when the
    /// stripped text cannot be built inside `room`.
    fn text_residual_bounded(&self, text: &[u8], room: usize) -> Option<bool> {
        let cleaned = self.strip_known_placeholders_bounded(text, room)?;
        let cleaned = std::str::from_utf8(&cleaned).ok()?;
        Some(self.has_finding(cleaned))
    }

    /// Verify a whole-body text replacement using only the scratch room left
    /// by its retained allocation. Sequential placeholder removal may keep two
    /// scratch buffers live, so their capacities share that remaining room.
    fn text_has_residual(&self, redacted: &[u8], scratch_ceiling: usize) -> Option<bool> {
        self.text_residual_bounded(redacted, scratch_ceiling)
    }

    /// `ScanMode::All` redact mode: after applying the same redaction the
    /// response transform performs, decide whether any *unredactable* PII still
    /// remains, so the caller can fail closed (reject) instead of forwarding the
    /// body while reporting it `redacted`.
    ///
    /// The all-mode redactor rewrites JSON string values (with serialized
    /// argument documents handled structurally), but cannot rewrite PII carried
    /// in an object key, a numeric scalar, a cross-token/contextual custom
    /// pattern, or a duplicate-key value dropped from the parsed tree. Because
    /// all-mode detection now unions a raw-body pass, those are detected — so
    /// without this re-scan the plugin would emit false "redacted" telemetry
    /// while still delivering the PII.
    ///
    /// This mirrors `redact_json_strings`' structural carve-out: top-level
    /// structural scalar values (`model`, `id`, token counts, …) are deliberately
    /// preserved even when they incidentally match a PII regex, so they are NOT
    /// residual leaks. To run the same union detection without those preserved
    /// scalars re-triggering, the re-scan is done on a copy whose top-level
    /// structural scalars are blanked to an empty string. Blanking only the
    /// scalar values keeps the surrounding JSON structure intact, so a contextual
    /// pattern such as `"role"\s*:` still matches while a preserved
    /// `"created": 1700000000` no longer does.
    ///
    /// The residual scan also strips the redactor's own placeholder markers
    /// (`strip_known_placeholders`) before matching: a successfully redacted
    /// custom pattern can render an identifier that matches its own regex. The
    /// marker would otherwise report a false residual leak (turning a fully
    /// redacted body into a spurious 502).
    fn redact_leaves_residual(&self, original: &Value, body_len: usize, ceiling: usize) -> bool {
        if self.detection_pattern_count == 0 {
            return false;
        }
        // One live-capacity ledger for every verification copy (#6657): the
        // cloned tree is charged BEFORE it is made (its serialized size is
        // body_len until redaction growth is charged against it), and the
        // strip scratch and the residual serialization must each fit the
        // room the still-live clone leaves. Anything that does not fit is
        // residual (fail closed), never materialised beside the clone.
        let mut ledger = LiveCapacityLedger::new(ceiling);
        if !ledger.try_charge(body_len) {
            return true;
        }
        let mut redacted = original.clone();
        let budget = RedactionBudget::for_response(body_len, ceiling);
        self.redact_all_document_strings(&mut redacted, &budget);
        if budget.is_exhausted() {
            return true;
        }
        if !ledger.restate(body_len.saturating_add(budget.charged_growth())) {
            return true;
        }
        blank_top_level_structural_scalars(&mut redacted);

        // Union the same two passes as `detect_matches_in_decoded_json`, but run
        // each over text with the redactor's placeholder markers removed so the
        // markers cannot re-trigger their own pattern.
        let mut texts: Vec<Cow<'_, str>> = Vec::new();
        collect_decoded_json_strings(&redacted, &mut texts);
        collect_decoded_argument_tokens(&redacted, &mut texts);
        // A match that spans two stream frames of an array document survives a
        // string-by-string redaction. The joined copies are charged before the
        // strip scratch is sized.
        if let Some(frames) = stream_frame_array(&redacted) {
            let before = texts.len();
            self.extract_record_texts(frames, &mut texts);
            let joined = owned_text_capacity(texts.iter().skip(before));
            if !ledger.try_charge(joined) {
                return true;
            }
        }
        for text in &texts {
            match self.text_residual_bounded(text.as_ref().as_bytes(), ledger.room()) {
                Some(true) => return true,
                Some(false) => {}
                None => return true,
            }
        }
        drop(texts);
        // The raw/contextual pass serializes the candidate beside the live
        // clone; a candidate that does not fit the remaining room is not
        // deliverable, so it is treated as residual (fail closed) rather
        // than materialised.
        let Some(serialized) =
            crate::proxy::response_buffer_budget::bounded_json_vec(&redacted, ledger.room())
        else {
            return true;
        };
        if !ledger.try_charge(serialized.capacity()) {
            return true;
        }
        self.text_residual_bounded(&serialized, ledger.room())
            .unwrap_or(true)
    }

    /// `ScanMode::Content` redact mode: decide whether the structured redactor
    /// would leave detectable content in the extracted completion texts, so
    /// the caller can fail closed (reject) instead of forwarding the body
    /// while reporting it `redacted`. Two shapes are detectable but not
    /// rewritable: a match that exists only across adjacent content-array
    /// parts (each part alone is clean, so per-part redaction rewrites
    /// nothing), and tool-argument content the argument redactor cannot
    /// rewrite (a decoded object key or numeric scalar).
    fn content_redact_leaves_residual(
        &self,
        original: &Value,
        body_len: usize,
        ceiling: usize,
    ) -> bool {
        if self.detection_pattern_count == 0 {
            return false;
        }
        // Same one-window live-capacity ledger as the all-fields pre-check
        // (#6657): the clone is charged before it is made and every strip
        // must fit the room it leaves.
        let mut ledger = LiveCapacityLedger::new(ceiling);
        if !ledger.try_charge(body_len) {
            return true;
        }
        let mut redacted = original.clone();
        let budget = RedactionBudget::for_response(body_len, ceiling);
        self.redact_response_json(&mut redacted, &budget);
        if budget.is_exhausted() {
            return true;
        }
        if !ledger.restate(body_len.saturating_add(budget.charged_growth())) {
            return true;
        }
        let texts = self.extract_completion_texts(&redacted);
        // Owned extraction joins are resident beside the clone; charge them
        // before stripping so the scratch cannot stack on top unaccounted.
        if !ledger.try_charge(owned_text_capacity(texts.iter())) {
            return true;
        }
        texts.iter().any(|text| {
            !matches!(
                self.text_residual_bounded(text.as_ref().as_bytes(), ledger.room()),
                Some(false)
            )
        })
    }

    /// `ScanMode::All` redact mode, SSE bodies: decide whether redaction would
    /// leave residual detectable content, so the caller can fail closed instead
    /// of forwarding the original bytes while reporting them `redacted`.
    ///
    /// The SSE transform (`rewrite_sse_body`) only rewrites `data:` payloads that
    /// parse as JSON. A plaintext or malformed `data:` frame (e.g.
    /// `data: contact user@example.com`) is matched by the raw-body union in
    /// detection but cannot be rewritten. This mirrors the JSON
    /// `redact_leaves_residual` fail-closed: run the same redaction the transform
    /// performs, then re-scan the client-visible candidate (with the redactor's
    /// own placeholder markers and preserved structural scalars excluded). If
    /// unrewritable content still matches, the caller must reject.
    /// `ceiling` is this response's retained ceiling; the candidate is built
    /// under a budget window of that size, reserved before it exists.
    ///
    /// Returns `None` when the aggregate retained-response budget refused the
    /// window — the caller must select the shared capacity terminal rather than
    /// classify the refusal as residual restricted content. `Some(true)` means
    /// redaction would leave residual detectable content; `Some(false)` means
    /// the candidate is clean.
    fn redact_sse_leaves_residual(&self, body: &[u8], ceiling: usize) -> Option<bool> {
        if self.detection_pattern_count == 0 {
            return Some(false);
        }
        // The candidate here is a COMPLETE would-be client-visible body, built
        // during INSPECTION — before any producer phase has opened a transform
        // window. Building it against the process fallback ceiling would leave a
        // full-size attacker-shaped replacement resident beside the response body
        // with nothing charged for it, which is exactly the aggregate-bound
        // bypass this advisory closes. So a window sized to THIS response's
        // retained ceiling is reserved first and released as soon as the scan is
        // done, keeping the peak at the documented two ceilings; a budget that
        // cannot admit it fails closed as capacity rather than materialising the
        // candidate anyway (GHSA-pwcm-6rh8-f2gh).
        let window = crate::proxy::response_buffer_budget::ResponseTransformWindow::open(ceiling)?;
        // Scan the exact bytes the client would receive: transformed output
        // when redaction changed an event, otherwise the original framing.
        // The residual pass masks only preserved top-level structural scalar
        // spans, so duplicate keys and formatting remain visible and matches in
        // cross-event, key, numeric, or non-data content still fail closed.
        let redacted = match self.rewrite_sse_body(body, window.window_bytes()) {
            SseRewrite::Rewritten(output) => Some(output),
            SseRewrite::Unchanged => None,
            // A refused rewrite delivers nothing redacted: fail closed.
            SseRewrite::Refused => return Some(true),
        };
        let residual = self.sse_body_has_residual(redacted.as_deref().unwrap_or(body), ceiling);
        drop(redacted);
        drop(window);
        Some(residual)
    }

    /// Re-scan an SSE body produced by [`Self::rewrite_sse_body`]. Scan-all
    /// redaction deliberately preserves top-level structural scalar values in
    /// each JSON event, matching the buffered JSON path. Blank those values in
    /// both decoded and raw/contextual passes so an IP-shaped `id` does not
    /// cause a false residual, while keys, numbers outside the carve-out,
    /// non-`data:` fields, and cross-token patterns remain fail-closed.
    fn sse_body_has_residual(&self, redacted: &[u8], ceiling: usize) -> bool {
        // Placeholder-stripping scratch shares the one window beside the
        // candidate body itself (#6657); a strip that cannot fit is residual.
        let scratch_room = ceiling.saturating_sub(redacted.len());
        let Ok(redacted_str) = std::str::from_utf8(redacted) else {
            // Redacted output is not valid UTF-8 — cannot re-scan safely, so
            // fail closed rather than risk forwarding undetectable residual.
            return true;
        };
        let parsed = parse_sse_data_frames_checked(redacted);
        if !parsed.fully_parsed {
            return true;
        }
        let (mut frames, events) = (parsed.frames, parsed.events);
        if self.scan_mode == ScanMode::Content {
            let accumulated = self
                .extract_sse_completion_texts_checked(&frames, &events)
                .texts;
            return accumulated.iter().any(|text| {
                !matches!(
                    self.text_residual_bounded(text.as_bytes(), scratch_room),
                    Some(false)
                )
            });
        }

        // Reassemble while event routing metadata (`type`, indexes) is still
        // present. Structural masking is only for the decoded-token and raw
        // residual passes; doing it first would hide Responses delta kinds and
        // let a match split across their argument events escape this re-scan.
        let accumulated = self
            .extract_sse_completion_texts_checked(&frames, &events)
            .texts;

        for frame in &mut frames {
            blank_top_level_structural_scalars(frame);
        }
        let mut texts: Vec<Cow<'_, str>> = Vec::new();
        for frame in &frames {
            collect_decoded_json_strings(frame, &mut texts);
            collect_decoded_argument_tokens(frame, &mut texts);
        }
        for text in &texts {
            if !matches!(
                self.text_residual_bounded(text.as_ref().as_bytes(), scratch_room),
                Some(false)
            ) {
                return true;
            }
        }

        for text in &accumulated {
            if !matches!(
                self.text_residual_bounded(text.as_bytes(), scratch_room),
                Some(false)
            ) {
                return true;
            }
        }

        // Keep the raw/contextual pass without letting preserved structural
        // scalar values re-trigger it. Mask only their exact raw byte spans:
        // canonicalizing parsed frames here would drop duplicate members or
        // whitespace that the client still receives when no transform occurs.
        let Some(sanitized) = mask_sse_top_level_structural_scalars(redacted_str) else {
            return true;
        };
        // The masked copy is resident beside the candidate; the final strip
        // gets only what both leave in the window.
        let final_room = scratch_room.saturating_sub(sanitized.capacity());
        !matches!(
            self.text_residual_bounded(sanitized.as_bytes(), final_room),
            Some(false)
        )
    }

    fn redact_string_value(&self, value: &mut Value, budget: &RedactionBudget) {
        let Some(text) = value.as_str() else {
            return;
        };
        let redacted = self.redact_text(text, budget);
        if redacted != text {
            *value = Value::String(redacted);
        }
    }

    fn redact_content_value(&self, value: &mut Value, budget: &RedactionBudget) {
        if value.is_string() {
            self.redact_string_value(value, budget);
            return;
        }
        if let Some(parts) = value.as_array_mut() {
            for part in parts {
                self.redact_content_part(part, budget);
            }
        }
    }

    fn redact_content_part(&self, part: &mut Value, budget: &RedactionBudget) {
        for name in CONTENT_PART_TEXT_MEMBERS {
            if let Some(text) = part.get_mut(*name) {
                self.redact_string_value(text, budget);
            }
        }
        for cited in cited_answer_parts_mut(part) {
            self.redact_content_part(cited, budget);
        }
        if let Some(thinking) = part.get_mut("thinking") {
            self.redact_content_value(thinking, budget);
        }
    }

    /// Mirror of `collect_output_item` and `collect_item_side_texts`.
    fn redact_output_item(&self, item: &mut Value, budget: &RedactionBudget) {
        visit_output_item_fields_mut(item, &mut |field, _, value| match field {
            OutputItemField::ToolName => self.redact_string_value(value, budget),
            OutputItemField::ToolInput if value.is_string() => {
                self.redact_arguments_value(value, budget);
            }
            OutputItemField::ToolInput => self.redact_decoded_arguments_value(value, budget),
            OutputItemField::ToolResult => visit_tool_result_strings_mut(value, &mut |text| {
                self.redact_tool_result_string(text, budget);
            }),
            OutputItemField::ToolDefinitions => visit_tool_descriptions_mut(value, &mut |text| {
                self.redact_string_value(text, budget);
            }),
            OutputItemField::Parts => {
                self.redact_content_value(value, budget);
                for part in value.as_array_mut().into_iter().flatten() {
                    self.redact_part_annotations(part, budget);
                }
            }
        });
    }

    fn redact_part_annotations(&self, part: &mut Value, budget: &RedactionBudget) {
        let annotations = part.get_mut("annotations").and_then(Value::as_array_mut);
        for annotation in annotations.into_iter().flatten() {
            self.redact_annotation(annotation, budget);
        }
    }

    /// Mirror of the citations that `collect_block_side_texts` reads.
    fn redact_block_citations(&self, block: &mut Value, budget: &RedactionBudget) {
        visit_block_citations_mut(block, &mut |text| self.redact_string_value(text, budget));
    }

    /// Mirror of the Gemini sources that `collect_block_side_texts` reads.
    fn redact_candidate_sources(&self, candidate: &mut Value, budget: &RedactionBudget) {
        let matches = |text: &str| self.has_finding(text);
        visit_candidate_sources_mut(candidate, &matches, &mut |text| {
            self.redact_string_value(text, budget);
        });
    }

    /// Empty the search suggestions of each Gemini candidate that show a match.
    /// Their HTML can hide it from a scan of the string itself.
    fn redact_shown_markup(&self, frame: &mut Value) {
        let candidates = frame.get_mut("candidates").and_then(Value::as_array_mut);
        let matches = |text: &str| self.has_finding(text);
        for candidate in candidates.into_iter().flatten() {
            visit_candidate_sources_mut(candidate, &matches, &mut |_| {});
        }
    }

    fn redact_annotation(&self, annotation: &mut Value, budget: &RedactionBudget) {
        visit_annotation_texts_mut(annotation, &mut |text| {
            self.redact_string_value(text, budget);
        });
    }

    /// Redact one string of a tool result.
    ///
    /// Such a string is often a JSON document, so its decoded strings are
    /// rewritten first, as for tool input. The second pass rewrites a match in a
    /// number or a member name: nothing runs a tool result, so it may stop being
    /// valid JSON, and a common value such as a ten-digit timestamp must not turn
    /// a redactable response into a refusal. A pattern may match its own
    /// placeholder, so that pass leaves the ones of the first pass alone, unless a
    /// match extends across one.
    fn redact_tool_result_string(&self, value: &mut Value, budget: &RedactionBudget) {
        let has_match = |value: &Value| {
            let text = value.as_str().unwrap_or_default();
            self.text_residual_bounded(text.as_bytes(), usize::MAX) != Some(false)
        };
        self.redact_arguments_value(value, budget);
        if !has_match(value) {
            return;
        }
        if let Some(text) = value.as_str() {
            *value = Value::String(self.redact_text_between_placeholders(text, budget));
        }
        if has_match(value) {
            self.redact_string_value(value, budget);
        }
    }

    /// Redact what a tool that the provider ran returned in one content block or
    /// part. Mirror of `collect_block_side_texts`.
    fn redact_block_side_texts(&self, block: &mut Value, budget: &RedactionBudget) {
        rewrite_tool_output(block, &mut |text| self.redact_tool_text(text, budget));
    }

    /// [`Self::redact_tool_result_string`] for a string that a block visitor
    /// hands over.
    fn redact_tool_text(&self, text: &mut String, budget: &RedactionBudget) {
        let mut value = Value::String(std::mem::take(text));
        self.redact_tool_result_string(&mut value, budget);
        if let Value::String(redacted) = value {
            *text = redacted;
        }
    }

    /// [`Self::redact_text`] for the parts of `text` between placeholders.
    fn redact_text_between_placeholders(&self, text: &str, budget: &RedactionBudget) -> String {
        let patterns = self.pii_patterns.iter().chain(self.blocked_phrases.iter());
        let mut upcoming: Vec<_> = patterns
            .map(|pattern| pattern.placeholder.as_str())
            .filter(|placeholder| !placeholder.is_empty())
            .map(|placeholder| text.match_indices(placeholder).peekable())
            .collect();
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        loop {
            for occurrences in &mut upcoming {
                while occurrences.next_if(|(at, _)| *at < cursor).is_some() {}
            }
            let next = upcoming
                .iter_mut()
                .filter_map(|occurrences| occurrences.peek().copied())
                .min_by_key(|(at, placeholder)| (*at, std::cmp::Reverse(placeholder.len())));
            let end = next.map_or(text.len(), |(at, _)| at);
            out.push_str(&self.redact_text(&text[cursor..end], budget));
            let Some((at, placeholder)) = next else {
                return out;
            };
            out.push_str(placeholder);
            cursor = at + placeholder.len();
        }
    }

    fn redact_function_value(&self, value: &mut Value, budget: &RedactionBudget) {
        if let Some(name) = value.get_mut("name") {
            self.redact_string_value(name, budget);
        }
        if let Some(arguments) = value.get_mut("arguments") {
            self.redact_arguments_value(arguments, budget);
        }
    }

    /// Redact a tool/function `arguments` string.
    ///
    /// When the string parses as JSON, only its decoded string values are
    /// redacted and the document re-serialized,
    /// so JSON escapes such as `\u0040` cannot carry content past redaction.
    /// Re-serialization is semantically transparent to the tool client, which
    /// parses the arguments as JSON. Matches carried in structurally
    /// unrewritable positions — decoded object keys and numeric scalars — are
    /// deliberately left in place for the residual re-scan to fail closed on;
    /// raw string replacement over the serialized document would instead
    /// rename keys or turn a numeric document into non-JSON placeholder text
    /// and erase the evidence that re-scan needs. A non-JSON arguments string
    /// is plain text and is redacted directly.
    fn redact_arguments_value(&self, value: &mut Value, budget: &RedactionBudget) {
        let Some(text) = value.as_str() else {
            return;
        };
        let Ok(mut decoded) = serde_json::from_str::<Value>(text) else {
            self.redact_string_value(value, budget);
            return;
        };
        let original = decoded.clone();
        let allowance_before = budget.remaining.get();
        redact_json_strings(
            &mut decoded,
            &self.pii_patterns,
            &self.blocked_phrases,
            &self.allowlist,
            false,
            budget,
        );
        if budget.is_exhausted() || decoded == original {
            return;
        }
        // The leaves were charged as decoded strings, but the document is
        // re-serialized, and JSON escaping can multiply a placeholder (a
        // control character becomes `\u00XX`). Serialize under the allowance
        // this string had before its leaves were charged, then charge whatever
        // net growth the serialized form adds on top of the leaf charges.
        let mut writer =
            crate::proxy::response_buffer_budget::BoundedResponseBodySink::with_ceiling(
                text.len().saturating_add(allowance_before),
            );
        if serde_json::to_writer(&mut writer, &decoded).is_err() {
            budget.fail();
            return;
        }
        let Some(rewritten) = writer.finish() else {
            budget.fail();
            return;
        };
        let Ok(mut rewritten) = String::from_utf8(rewritten) else {
            budget.fail();
            return;
        };
        // The rewritten document is itself embedded as a JSON string, so its
        // growth is measured escaped; the leaf charges already paid part of it.
        let charged = allowance_before.saturating_sub(budget.remaining.get());
        let growth = json_escaped_len(&rewritten).saturating_sub(json_escaped_len(text));
        let extra = growth.saturating_sub(charged);
        if extra > 0 && !budget.charge_growth(extra) {
            return;
        }
        rewritten.shrink_to_fit();
        *value = Value::String(rewritten);
    }

    /// `ScanMode::All` redaction of a JSON body. The frames of a stream are read as
    /// a client shows them, like the events of [`Self::redact_sse_event`].
    fn redact_all_document_strings(&self, json: &mut Value, budget: &RedactionBudget) {
        if stream_frame_array(json).is_some() {
            for frame in json.as_array_mut().into_iter().flatten() {
                self.redact_shown_markup(frame);
            }
        }
        self.redact_all_strings_with_argument_shield(json, budget);
    }

    /// `ScanMode::All` raw string redaction with tool/function argument
    /// documents handled structurally.
    ///
    /// To the generic raw pass (`redact_json_strings`) a serialized argument
    /// document is just another string value, so it would rewrite a match in
    /// a decoded object key or numeric scalar into a renamed key or non-JSON
    /// placeholder text — and erase the evidence the residual re-scan needs
    /// to fail closed on. Argument strings therefore first get the decoded
    /// value-safe redaction (`redact_arguments_value`) and are then shielded
    /// from the raw pass; argument positions holding non-string values keep
    /// today's raw pass behavior. Both visits see the same positions in the
    /// same order because shielding substitutes `Value::Null` without changing
    /// the surrounding structure.
    fn redact_all_strings_with_argument_shield(&self, json: &mut Value, budget: &RedactionBudget) {
        let mut shielded: Vec<Option<Value>> = Vec::new();
        for_each_argument_value(json, &mut |value| {
            self.redact_arguments_value(value, budget);
            let arguments = if value.is_string() {
                Some(value.take())
            } else {
                None
            };
            shielded.push(arguments);
        });
        redact_json_strings(
            json,
            &self.pii_patterns,
            &self.blocked_phrases,
            &self.allowlist,
            true,
            budget,
        );
        let mut restored = shielded.into_iter();
        for_each_argument_value(json, &mut |value| {
            if let Some(Some(arguments)) = restored.next() {
                *value = arguments;
            }
        });
    }

    /// Redact every model-authored field of one assistant message: the fields
    /// `collect_document_texts` reads, through the same shared walk.
    fn redact_message_like(&self, value: &mut Value, budget: &RedactionBudget) {
        visit_message_fields_mut(value, &mut |field, value| match field {
            MessageField::Content => self.redact_content_value(value, budget),
            MessageField::Text | MessageField::ToolName => self.redact_string_value(value, budget),
            MessageField::ToolArguments if value.is_string() => {
                self.redact_arguments_value(value, budget);
            }
            MessageField::ToolArguments | MessageField::Document => {
                self.redact_decoded_arguments_value(value, budget);
            }
        });
    }

    /// Redact content in supported AI response JSON shapes. Field-for-field
    /// mirror of `collect_document_texts` and `collect_side_texts`.
    ///
    /// A document that is one JSON array of stream frames is rewritten frame by
    /// frame. A match that exists only ACROSS frames is not rewritable in any
    /// single frame and fails closed through the residual re-scan.
    fn redact_response_json(&self, json: &mut Value, budget: &RedactionBudget) {
        if stream_frame_array(json).is_some() {
            if let Some(frames) = json.as_array_mut() {
                for frame in frames {
                    self.redact_document_json(frame, budget);
                }
            }
            return;
        }
        self.redact_document_json(json, budget);
    }

    fn redact_document_json(&self, json: &mut Value, budget: &RedactionBudget) {
        if let Some(choices) = json.get_mut("choices").and_then(Value::as_array_mut) {
            for choice in choices {
                if let Some(text) = choice.get_mut("text") {
                    self.redact_string_value(text, budget);
                }
            }
        }
        visit_assistant_messages_mut(json, &mut |message| {
            self.redact_message_like(message, budget);
        });

        if let Some(output_text) = json.get_mut("output_text") {
            self.redact_string_value(output_text, budget);
        }
        if let Some(output) = json.get_mut("output").and_then(Value::as_array_mut) {
            for item in output {
                self.redact_output_item(item, budget);
            }
        }
        if let Some(message) = response_error_message_mut(json) {
            self.redact_string_value(message, budget);
        }

        // Amazon Bedrock Converse: output.message.content[].text, plus a
        // `toolUse` block's name and decoded `input` and a `reasoningContent`
        // block's `reasoningText.text`. Mirrors the extraction above so
        // detection and redaction stay symmetric.
        if let Some(content) = json
            .get_mut("output")
            .and_then(|output| output.get_mut("message"))
            .and_then(|message| message.get_mut("content"))
        {
            self.redact_content_value(content, budget);
            if let Some(blocks) = content.as_array_mut() {
                for block in blocks {
                    if let Some(tool_use) = block.get_mut("toolUse") {
                        if let Some(name) = tool_use.get_mut("name") {
                            self.redact_string_value(name, budget);
                        }
                        if let Some(input) = tool_use.get_mut("input") {
                            self.redact_decoded_arguments_value(input, budget);
                        }
                    }
                    if let Some(text) = block
                        .get_mut("reasoningContent")
                        .and_then(|reasoning| reasoning.get_mut("reasoningText"))
                        .and_then(|reasoning| reasoning.get_mut("text"))
                    {
                        self.redact_string_value(text, budget);
                    }
                    self.redact_block_side_texts(block, budget);
                    self.redact_block_citations(block, budget);
                }
            }
        }

        // Anthropic: content[].text, plus a tool-use block's `name` and its
        // decoded `input` document. Field-for-field mirror of the extraction
        // above, so a match the detector found in a tool block is rewritable
        // rather than a hard failure.
        if let Some(content) = json.get_mut("content").and_then(|c| c.as_array_mut()) {
            for block in content.iter_mut() {
                if block.get("type").and_then(|t| t.as_str()) == Some("text")
                    && let Some(text) = block.get("text").and_then(|t| t.as_str())
                {
                    let redacted = self.redact_text(text, budget);
                    if redacted != text {
                        block["text"] = Value::String(redacted);
                    }
                }
                if let Some(name) = block.get_mut("name") {
                    self.redact_string_value(name, budget);
                }
                if let Some(input) = block.get_mut("input") {
                    self.redact_decoded_arguments_value(input, budget);
                }
                if let Some(thinking) = block.get_mut("thinking") {
                    self.redact_string_value(thinking, budget);
                }
                self.redact_block_side_texts(block, budget);
                self.redact_block_citations(block, budget);
            }
        }

        // Google Gemini: candidates[].content.parts[].text, plus a
        // `functionCall` part's name and decoded `args` document — the same
        // three fields `redact_sse_frame` rewrites on the streamed form.
        if let Some(candidates) = json.get_mut("candidates").and_then(Value::as_array_mut) {
            for candidate in candidates {
                self.redact_candidate_sources(candidate, budget);
                let parts = candidate
                    .get_mut("content")
                    .and_then(|content| content.get_mut("parts"));
                for part in one_or_many_mut(parts) {
                    if let Some(text) = part.get_mut("text") {
                        self.redact_string_value(text, budget);
                    }
                    self.redact_block_side_texts(part, budget);
                    rewrite_gemini_tool_json(part, &mut |text| {
                        self.redact_tool_text(text, budget);
                    });
                    let Some(call) = part.get_mut("functionCall") else {
                        continue;
                    };
                    if let Some(name) = call.get_mut("name") {
                        self.redact_string_value(name, budget);
                    }
                    if let Some(args) = call.get_mut("args") {
                        self.redact_decoded_arguments_value(args, budget);
                    }
                }
            }
        }

        // Amazon Bedrock Titan: results[].outputText.
        if let Some(results) = json.get_mut("results").and_then(Value::as_array_mut) {
            for result in results {
                if let Some(text) = result.get_mut("outputText") {
                    self.redact_string_value(text, budget);
                }
            }
        }

        // Whole completions held in one root member: Ollama `/api/generate`
        // (`response`, `thinking`), Hugging Face TGI `/generate`
        // (`generated_text`), and Bedrock Meta Llama (`generation`).
        for name in ["response", "thinking", "generated_text", "generation"] {
            if let Some(text) = json.get_mut(name) {
                self.redact_string_value(text, budget);
            }
        }

        // Bedrock Mistral `outputs[].text` and Cohere `generations[].text`.
        for results in ["outputs", "generations"] {
            if let Some(results) = json.get_mut(results).and_then(Value::as_array_mut) {
                for result in results {
                    if let Some(text) = result.get_mut("text") {
                        self.redact_string_value(text, budget);
                    }
                }
            }
        }

        // Cohere v1: top-level `text`, the requested tool calls, and the echoed
        // `chat_history[]` turns. Field-for-field mirror of
        // `collect_cohere_completion_texts`.
        if let Some(text) = json.get_mut("text") {
            self.redact_string_value(text, budget);
        }
        self.redact_cohere_tool_calls(json, budget);
        if let Some(history) = json.get_mut("chat_history").and_then(Value::as_array_mut) {
            for turn in history {
                if let Some(message) = turn.get_mut("message") {
                    self.redact_string_value(message, budget);
                }
                self.redact_cohere_tool_calls(turn, budget);
            }
        }

        // Hugging Face TGI: a top-level ARRAY document, so this arm rewrites
        // the document root. Mirror of `collect_tgi_generated_texts`.
        if let Some(items) = json.as_array_mut() {
            for item in items {
                if let Some(generated) = item.get_mut("generated_text") {
                    self.redact_string_value(generated, budget);
                }
            }
        }
    }

    /// Mirror of `collect_cohere_tool_calls`.
    fn redact_cohere_tool_calls(&self, turn: &mut Value, budget: &RedactionBudget) {
        let Some(tool_calls) = turn.get_mut("tool_calls").and_then(Value::as_array_mut) else {
            return;
        };
        for call in tool_calls {
            if let Some(name) = call.get_mut("name") {
                self.redact_string_value(name, budget);
            }
            if let Some(parameters) = call.get_mut("parameters") {
                self.redact_decoded_arguments_value(parameters, budget);
            }
        }
    }

    /// Shared action handler for detected PII/blocked content.
    fn mark_rejected(ctx: &mut RequestContext, reason: impl Into<String>) {
        let reason: String = reason.into();
        merge_metadata_list(ctx, "ai_response_guard_rejected", &reason);
    }

    fn respond_to_detection(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        detected: &[String],
    ) -> PluginResult {
        match self.action {
            GuardAction::Reject => {
                debug!(
                    "ai_response_guard: content detected (types: {:?}), rejecting response",
                    detected
                );
                Self::mark_rejected(ctx, detected.join(","));
                let types_json: Vec<String> = detected
                    .iter()
                    .map(|t| format!("\"{}\"", escape_json_string(t)))
                    .collect();
                PluginResult::Reject {
                    status_code: 502,
                    body: format!(
                        r#"{{"error":"AI response blocked by content guard","detected_types":[{}],"message":"Response contains restricted content that was blocked before delivery."}}"#,
                        types_json.join(","),
                    ),
                    headers: HashMap::new(),
                }
            }
            GuardAction::Warn => {
                warn_sampled!(
                    "ai_response_guard: content detected (types: {:?}), passing through (warn mode)",
                    detected
                );
                merge_metadata_list(ctx, "ai_response_guard_detected", &detected.join(","));
                PluginResult::Continue
            }
            GuardAction::Redact => {
                if !super::response_body_rewrite_allowed(response_status) {
                    debug!(
                        response_status,
                        "ai_response_guard: governed range/delta response cannot be safely redacted; rejecting"
                    );
                    Self::mark_rejected(ctx, detected.join(","));
                    let types_json: Vec<String> = detected
                        .iter()
                        .map(|t| format!("\"{}\"", escape_json_string(t)))
                        .collect();
                    return PluginResult::Reject {
                        status_code: 502,
                        body: format!(
                            r#"{{"error":"AI response blocked by content guard","detected_types":[{}],"message":"Response contains restricted content that could not be redacted before delivery."}}"#,
                            types_json.join(","),
                        ),
                        headers: HashMap::new(),
                    };
                }
                merge_metadata_list(ctx, "ai_response_guard_redacted", &detected.join(","));
                // `Continue` here is a PROMISE that the producer phase will
                // install a redacted replacement, not a decision to deliver
                // these bytes. Record the promise in typed request state so a
                // producer that returns `None` — refused ceiling, refused
                // scratch, a representation this plugin's rewriter cannot
                // address — cannot silently become "unchanged" and forward the
                // original detected body (GHSA-pwcm-6rh8-f2gh). The instance
                // discharges its own entry when it installs bytes;
                // `finalize_client_visible_response_body` rejects anything
                // still outstanding.
                let replay = ctx.finalized_response_replay;
                let state = ctx.plugin_state_mut();
                state
                    .ai_response_guard_pending_redactions
                    .insert(self.instance_id, detected.join(","));
                if replay {
                    state
                        .ai_response_guard_replay_redactions
                        .insert(self.instance_id);
                }
                PluginResult::Continue
            }
        }
    }

    /// Whether this instance's configuration can actually refuse a response.
    ///
    /// `require_json` / `required_fields` reject independently of `action`; the
    /// detection rules only reject or redact when `action` is not `warn`. A
    /// `warn`-only instance is pass-through by construction, which is why it
    /// neither rejects an uninspectable representation nor CLAIMS one at the
    /// shared representation gate.
    fn has_enforcing_disposition(&self) -> bool {
        self.require_json || !self.required_fields.is_empty() || self.action != GuardAction::Warn
    }

    /// Whether some configured rule decides on the VALUES of a parsed JSON
    /// document (detection, required members, completion length). `require_json`
    /// alone only asks whether the bytes parse, which duplicate members do not
    /// change, so it does not make an ambiguous document uninspectable.
    fn decides_on_collapsed_json(&self) -> bool {
        self.detection_pattern_count > 0
            || !self.required_fields.is_empty()
            || self.max_completion_length > 0
    }

    /// Whether some configured rule reads the completion text itself.
    fn reads_completion_texts(&self) -> bool {
        self.detection_pattern_count > 0 || self.max_completion_length > 0
    }

    fn respond_to_uninspectable(
        &self,
        ctx: &mut RequestContext,
        reason: &'static str,
        message: &'static str,
    ) -> PluginResult {
        let must_reject = self.has_enforcing_disposition();
        if must_reject {
            Self::mark_rejected(ctx, reason);
            PluginResult::Reject {
                status_code: 502,
                body: format!(
                    r#"{{"error":"AI response guard could not safely inspect the response","reason":"{}"}}"#,
                    escape_json_string(message)
                ),
                headers: HashMap::new(),
            }
        } else {
            merge_metadata_list(ctx, "ai_response_guard_warning", reason);
            PluginResult::Continue
        }
    }

    /// Check max completion length constraint.
    ///
    /// `max_completion_length` is documented and configured in **characters**
    /// (Unicode scalar values), so the measurement uses `chars().count()`
    /// rather than `str::len()` (UTF-8 bytes). Counting bytes would trip the
    /// guard early for multibyte completions (CJK, emoji, accented Latin),
    /// rejecting or warning before the operator-configured character limit.
    fn check_completion_length<S: AsRef<str>>(&self, texts: &[S]) -> Option<String> {
        if self.max_completion_length == 0 {
            return None;
        }
        for text in texts {
            let char_len = text.as_ref().chars().count();
            if char_len > self.max_completion_length {
                return Some(format!(
                    "Completion length {} exceeds maximum {}",
                    char_len, self.max_completion_length
                ));
            }
        }
        None
    }

    /// Extract and concatenate completion texts from parsed SSE frames.
    ///
    /// Handles the streaming formats:
    /// - OpenAI: `choices[].delta.content` keyed by choice `index`, the
    ///   refusal, reasoning, and transcript beside it, and legacy
    ///   `function_call` name/argument deltas
    /// - OpenAI Responses: output text, refusal, reasoning, transcript, and
    ///   tool input deltas, per output and part index
    /// - Anthropic: the Messages event protocol, reassembled per content-block
    ///   `index` by the shared reassembler into `$.content[*].text` prose and
    ///   `$.content[*].input` tool-use argument JSON
    /// - Gemini: `streamGenerateContent?alt=sse` frames, reassembled per
    ///   candidate `index` by the shared reassembler into
    ///   `$.candidates[*].content.parts[*].text` prose plus the candidate's
    ///   `functionCall` name and compactly serialized `args`
    /// - Hugging Face TGI: `/generate_stream` frames, whose `token.text`
    ///   fragments the shared reassembler concatenates into the buffered
    ///   document's `$[*].generated_text`
    /// - Cohere v2: `/v2/chat` events, reassembled by the shared reassembler
    ///   into the buffered `message` document's content, tool plan, tool calls,
    ///   and citation sources
    /// - Cohere v1 and Ollama: `text`, `response`, and `message.content`
    ///   fragments, concatenated by [`RecordTextAssembler`]
    ///
    /// An event that repeats finished output beside its fragments (a Responses
    /// API `*.done` or `response.completed` event, a Cohere v1 `stream-end`)
    /// contributes that output as texts of its own. What a tool the provider ran
    /// returned arrives only in those events.
    ///
    /// Returns one accumulated `String` per field and choice/block index, in the
    /// order the stream opened them within each field. Accumulated
    /// tool/function argument strings additionally contribute their decoded
    /// JSON tokens so escapes cannot hide content from detection.
    ///
    /// Also reports whether the stream was FULLY reassembled. `false` means a
    /// reassembled tool-argument document has duplicate object members, or a
    /// provider stream carried something the reassembler could not fold into
    /// its document — an Anthropic event, `delta.type`, or content-block index,
    /// or a malformed / unfoldable Gemini `candidates` frame — so the
    /// accumulated texts do not necessarily cover every client-visible byte; an
    /// enforcing caller must fail closed instead of clearing the response. A
    /// TGI frame whose `token` / `generated_text` violate the shape, or which
    /// carries alternative-token text outside the reconstructed completion,
    /// reports the same way.
    ///
    /// `events` are the SSE `event:` names of `frames`, in the same order and
    /// of the same length (exactly what `SseParse` produces). The parameter
    /// is deliberately NOT optional: an Anthropic stream may declare the event
    /// discriminator only on the `event:` line, and a caller that dropped the
    /// names would reassemble nothing from it while still being told the stream
    /// was fully reassembled (issue #4901).
    fn extract_sse_completion_texts_checked(
        &self,
        frames: &[Value],
        events: &[Option<SseEventName>],
    ) -> StreamTexts {
        let mut reassembler = SseReassembler::with_extended_provider_shapes();
        // Fragments of the dialects that name no event in `type`: Cohere v1
        // (over either framing) and Ollama.
        let mut records = RecordTextAssembler::default();
        // Output a stream event hands over whole rather than in fragments.
        let mut finished: Vec<Cow<'_, str>> = Vec::new();
        let mut side_texts: Vec<Cow<'_, str>> = Vec::new();

        for (frame_index, frame) in frames.iter().enumerate() {
            // Shared OpenAI chat/completions + Responses API + Anthropic
            // Messages + Gemini `streamGenerateContent` + Cohere v2 `/v2/chat`
            // reassembly covers prose, the refusal, reasoning, and transcript
            // beside it, tool/function names and arguments (legacy
            // `function_call` included), Responses deltas, Anthropic content
            // blocks, Gemini candidate parts, and Cohere events.
            let event = events.get(frame_index).copied().flatten();
            reassembler.push_event_frame(event, frame);
            records.push_frame(frame);
            collect_finished_frame_texts(frame, &mut finished);
            collect_side_texts(frame, &mut side_texts);
            collect_string_value(stream_error_message(frame), &mut side_texts);
        }

        let mut texts: Vec<String> = Vec::new();
        let mut fully_reassembled = !reassembler.provider_stream_uninspectable();
        for sse_text in reassembler.into_texts() {
            if matches!(
                sse_text.kind,
                SseTextKind::ChatToolArguments
                    | SseTextKind::ResponsesArguments
                    | SseTextKind::AnthropicToolInput
                    | SseTextKind::GeminiFunctionCallArgs
                    | SseTextKind::ChatFunctionCallArguments
                    | SseTextKind::CohereToolArguments
            ) {
                // A reassembled argument document with duplicate members is
                // read collapsed by the decoded pass but executed by the tool
                // client as sent: not evidence of a clean stream.
                if crate::util::json_dup_keys::str_ambiguity(&sse_text.text).is_some() {
                    fully_reassembled = false;
                }
                append_decoded_argument_texts(&sse_text.text, &mut texts);
            }
            texts.push(sse_text.text);
        }
        fully_reassembled &= records.complete();
        for (field, text) in records.into_texts() {
            if field.is_tool_arguments() {
                fully_reassembled &= crate::util::json_dup_keys::str_ambiguity(&text).is_none();
                append_decoded_argument_texts(&text, &mut texts);
            }
            texts.push(text);
        }
        texts.extend(finished.into_iter().map(Cow::into_owned));
        let completion_texts = texts.len();
        texts.extend(side_texts.into_iter().map(Cow::into_owned));
        StreamTexts {
            texts,
            completion_texts,
            fully_reassembled,
        }
    }

    /// Redact content fields in a single parsed SSE frame.
    ///
    /// `event` is the frame's SSE `event:` name when it carried one. Anthropic
    /// Messages events are routed from the JSON `type` field when present and
    /// from that name otherwise, mirroring how the reassembler that scanned
    /// them resolved the discriminator — an intermediary that strips the
    /// duplicated JSON `type` must not turn a redactable match into a hard
    /// failure.
    fn redact_sse_frame(
        &self,
        event: Option<SseEventName>,
        frame: &mut Value,
        budget: &RedactionBudget,
    ) {
        if let Some(choices) = frame.get_mut("choices").and_then(Value::as_array_mut) {
            for choice in choices {
                if let Some(text) = choice.get_mut("text") {
                    self.redact_string_value(text, budget);
                }
                for container in ["delta", "message"] {
                    if let Some(message) = choice.get_mut(container) {
                        self.redact_message_like(message, budget);
                    }
                }
            }
        }

        // Output an event repeats whole: mirror of `collect_finished_frame_texts`.
        visit_responses_event_fields_mut(frame, &mut |field, _, value| match field {
            ResponsesEventField::Text => self.redact_string_value(value, budget),
            ResponsesEventField::Arguments => self.redact_arguments_value(value, budget),
            ResponsesEventField::Part => {
                self.redact_content_part(value, budget);
                self.redact_part_annotations(value, budget);
            }
            ResponsesEventField::Item => self.redact_output_item(value, budget),
            ResponsesEventField::Annotation => self.redact_annotation(value, budget),
        });
        if cohere_v1_event_type(frame).is_some() {
            self.redact_document_json(frame, budget);
        }
        if let Some(response) = embedded_response_document_mut(frame) {
            self.redact_document_json(response, budget);
        }
        if let Some(message) = stream_error_message_mut(frame) {
            self.redact_string_value(message, budget);
        }

        let (is_responses_text, is_responses_tool_input) = frame
            .get("type")
            .and_then(Value::as_str)
            .map(|event_type| {
                (
                    is_responses_text_delta(event_type),
                    is_responses_tool_input_delta(event_type),
                )
            })
            .unwrap_or((false, false));
        if (is_responses_text || is_responses_tool_input)
            && let Some(delta) = frame.get_mut("delta")
        {
            if is_responses_tool_input {
                self.redact_arguments_value(delta, budget);
            } else {
                self.redact_string_value(delta, budget);
            }
        }

        // Anthropic streaming. The reassembler scans `content_block_delta`
        // prose, `input_json_delta` tool input, the `content_block_start` tool
        // name, and an `error` event's message, so redact mode has to be able
        // to rewrite all of them or a match confined to one would hard-fail
        // instead of being redacted. The JSON `type` field decides when it is
        // present (it describes the very payload being rewritten) and the SSE
        // `event:` line stands in when an intermediary stripped it. A match
        // that exists only ACROSS fragments is not rewritable in any single
        // frame and still fails closed through the residual re-scan.
        let anthropic_event = frame
            .get("type")
            .and_then(Value::as_str)
            .map(SseEventName::from_name)
            .or(event);
        match anthropic_event {
            Some(SseEventName::Anthropic(AnthropicEvent::ContentBlockDelta)) => {
                if let Some(delta) = frame.get_mut("delta") {
                    if let Some(text) = delta.get_mut("text") {
                        self.redact_string_value(text, budget);
                    }
                    // `partial_json` is one fragment of a serialized tool-input
                    // document, so it gets the same treatment as OpenAI
                    // tool-call `arguments`: value-safe redaction of the
                    // decoded document when the fragment happens to be
                    // self-contained JSON, plain string redaction otherwise.
                    if let Some(partial) = delta.get_mut("partial_json") {
                        self.redact_arguments_value(partial, budget);
                    }
                }
            }
            Some(SseEventName::Anthropic(AnthropicEvent::ContentBlockStart)) => {
                if let Some(name) = frame
                    .get_mut("content_block")
                    .and_then(|block| block.get_mut("name"))
                {
                    self.redact_string_value(name, budget);
                }
            }
            // A mid-stream `error` event's `error.message` is client-visible
            // free text the reassembler now scans.
            Some(SseEventName::Anthropic(AnthropicEvent::Error)) => {
                if let Some(message) = frame
                    .get_mut("error")
                    .and_then(|error| error.get_mut("message"))
                {
                    self.redact_string_value(message, budget);
                }
            }
            _ => {}
        }

        // Gemini `streamGenerateContent`. The reassembler scans a candidate's
        // `text` parts, its `functionCall` name, and its `functionCall.args`
        // document, so redact mode has to be able to rewrite all three or a
        // match confined to one would hard-fail instead of being redacted. A
        // match that exists only ACROSS frames is not rewritable in any single
        // frame and still fails closed through the residual re-scan.
        if let Some(candidates) = frame.get_mut("candidates").and_then(Value::as_array_mut) {
            for candidate in candidates {
                self.redact_candidate_sources(candidate, budget);
                let Some(parts) = candidate
                    .get_mut("content")
                    .and_then(|content| content.get_mut("parts"))
                    .and_then(Value::as_array_mut)
                else {
                    continue;
                };
                for part in parts {
                    if let Some(text) = part.get_mut("text") {
                        self.redact_string_value(text, budget);
                    }
                    let Some(call) = part.get_mut("functionCall") else {
                        continue;
                    };
                    if let Some(name) = call.get_mut("name") {
                        self.redact_string_value(name, budget);
                    }
                    if let Some(args) = call.get_mut("args") {
                        self.redact_decoded_arguments_value(args, budget);
                    }
                }
            }
        }

        // Cohere v2 `/v2/chat` events carry one fragment under `delta.message`:
        // content text, the tool plan, a tool call's name and arguments, or a
        // citation's sources. The same split-match rule applies.
        if is_cohere_v2_stream_frame(frame)
            && let Some(message) = frame
                .get_mut("delta")
                .and_then(|delta| delta.get_mut("message"))
        {
            if let Some(text) = message
                .get_mut("content")
                .and_then(|content| content.get_mut("text"))
            {
                self.redact_string_value(text, budget);
            }
            if let Some(plan) = message.get_mut("tool_plan") {
                self.redact_string_value(plan, budget);
            }
            if let Some(function) = message
                .get_mut("tool_calls")
                .and_then(|call| call.get_mut("function"))
            {
                self.redact_function_value(function, budget);
            }
            if let Some(sources) = message
                .get_mut("citations")
                .and_then(|citation| citation.get_mut("sources"))
            {
                self.redact_decoded_arguments_value(sources, budget);
            }
        }

        // Hugging Face TGI `/generate_stream`. The reassembler scans a frame's
        // `token.text` fragment and the terminal `generated_text`, so redact
        // mode has to be able to rewrite both or a match confined to one would
        // hard-fail instead of being redacted. A match that exists only ACROSS
        // frames is not rewritable in any single frame and still fails closed
        // through the residual re-scan.
        if is_tgi_stream_frame(frame) {
            let token_text = frame.get_mut("token").and_then(|t| t.get_mut("text"));
            if let Some(text) = token_text {
                self.redact_string_value(text, budget);
            }
            if let Some(generated) = frame.get_mut("generated_text") {
                self.redact_string_value(generated, budget);
            }
        }
    }

    /// Value-safe redaction of an ALREADY-decoded tool-argument document.
    ///
    /// Gemini's `functionCall.args` is a JSON object on the wire rather than
    /// the serialized string OpenAI and Anthropic use, so it needs the decoded
    /// branch of [`redact_arguments_value`](Self::redact_arguments_value)
    /// without the parse step, under the same rule: object member names and
    /// non-string scalars are left alone, so a match confined to one of those
    /// is not rewritten into an invalid document and still fails closed through
    /// the residual re-scan.
    fn redact_decoded_arguments_value(&self, value: &mut Value, budget: &RedactionBudget) {
        redact_json_strings(
            value,
            &self.pii_patterns,
            &self.blocked_phrases,
            &self.allowlist,
            false,
            budget,
        );
    }

    /// Rewrite one SSE event's JSON `data:` payload into `output`, or report
    /// that the event is unchanged. `None` is construction refusal.
    fn redact_sse_event(
        &self,
        output: &mut crate::proxy::response_buffer_budget::BoundedResponseBodySink,
        lines: &[&str],
        budget: &RedactionBudget,
    ) -> Option<bool> {
        let event = sse_event_name_of(lines);
        rewrite_sse_json_event_into(output, lines, |json| {
            if self.scan_mode == ScanMode::All {
                self.redact_shown_markup(json);
                self.redact_all_strings_with_argument_shield(json, budget);
            } else {
                self.redact_sse_frame(event, json, budget);
            }
        })
    }

    /// Redact an SSE response body, modifying complete SSE events while
    /// preserving the overall SSE framing. Returns `None` when no frame was
    /// modified (zero-copy happy path).
    ///
    /// Events and lines are split exactly as the shared SSE parser splits them
    /// (leading BOMs set aside, then CRLF, LF, or a lone CR), so CR-framed and
    /// mixed-framing streams are redacted rather than refused. Rewritten `data:`
    /// lines keep their original terminator, so streams round-trip without
    /// changing their line endings. Frame JSON is reserialized compactly by
    /// `serde_json::to_writer` into the bounded sink, which may alter
    /// whitespace within a frame — clients consuming SSE byte-for-byte should
    /// not depend on inner-frame formatting.
    ///
    /// The outcome distinguishes "nothing to rewrite" from a refused rewrite (ceiling, growth allowance, or a zero-width match). A
    /// refusal must never be discharged as a structural-only no-op: the
    /// placeholder exemption the residual scan applies to rewritten output does
    /// not apply to the ORIGINAL bytes a refused rewrite leaves behind.
    fn rewrite_sse_body(&self, body: &[u8], ceiling: usize) -> SseRewrite {
        let Ok(body_str) = std::str::from_utf8(body) else {
            return SseRewrite::Refused;
        };

        // Fast-skip the common "redact mode but no PII in the stream" case.
        // Scan-all mode unions decoded frame strings (so JSON escapes cannot hide
        // content) with a raw-body pass (so cross-token/contextual patterns and
        // unparseable `data:` payloads are not skipped here while the
        // reject/warn detection path would have flagged them).
        let parsed = parse_sse_data_frames_checked(body);
        let (frames, events) = (&parsed.frames, &parsed.events);
        let has_match = if self.scan_mode == ScanMode::All {
            !self
                .detect_matches_in_decoded_sse_frames(frames, events, Some(body_str))
                .is_empty()
        } else {
            let accumulated = self
                .extract_sse_completion_texts_checked(frames, events)
                .texts;
            let refs: Vec<&str> = accumulated.iter().map(String::as_str).collect();
            !self.detect_matches(&refs).is_empty()
        };
        if !has_match {
            return SseRewrite::Unchanged;
        }

        // Assembled eventwise through the ceiling-bounded sink, so the rewritten
        // stream is never materialised in full before the bound applies
        // (GHSA-pwcm-6rh8-f2gh). Each event is framed/serialized directly into
        // that sink — never as a complete would-be event `String` beside it.
        let budget = RedactionBudget::for_response(body.len(), ceiling);
        let Some((output, modified)) =
            rewrite_sse_events_bounded(body_str, ceiling, |output, lines| {
                self.redact_sse_event(output, lines, &budget)
            })
        else {
            return SseRewrite::Refused;
        };
        // A refused scalar rewrite leaves that match in place; discard the
        // partial stream and report the refusal so no caller discharges it.
        if budget.is_exhausted() {
            return SseRewrite::Refused;
        }

        if modified {
            SseRewrite::Rewritten(output)
        } else {
            SseRewrite::Unchanged
        }
    }

    // ───────────────────────── native gRPC inspection ─────────────────────────

    /// Resolve the canonical gRPC method key used for enrollment lookup.
    ///
    /// The backend-effective path the proxy bound at the backend-path boundary
    /// (`RequestContext::authorized_backend_path`, bound for every request on a
    /// `grpc`-enrolled instance because it opts into
    /// `requires_backend_path_resolution`) is authoritative and is never
    /// outranked by plugin-writable `grpc_full_method` metadata. Without the
    /// bound path, a guard-only route with `strip_listen_path` or a
    /// `backend_path` would decide enrollment on the client path, which the
    /// backend never receives, and skip an enrolled method entirely. Backends
    /// never echo `:path` in a response, so the request is the only correct
    /// source. A pre-dispatch synthetic reply has no bound path and keeps the
    /// provisional metadata / client path. The key is the trailing
    /// `/Service/Method`, the same resolution `body_validator` uses
    /// ([`resolve_grpc_method_path`]).
    fn grpc_method_path(ctx: &RequestContext) -> Cow<'_, str> {
        resolve_grpc_method_path(ctx)
    }

    /// Whether a configured gRPC contract governs this request's response.
    ///
    /// This is the single gate for the buffering vote, the inspection hook, and
    /// the redaction transform, so a method the operator never enrolled is
    /// never pulled onto the buffered path and never inspected opportunistically.
    fn grpc_inspection_applies(&self, ctx: &RequestContext) -> bool {
        let Some(grpc) = self.grpc.as_ref() else {
            return false;
        };
        ctx.is_native_grpc_request() && grpc.enrolls(&Self::grpc_method_path(ctx))
    }

    /// Whether this plugin's redaction transform owns this response's bytes.
    ///
    /// Matches the inspection/enrollment gate rather than the response
    /// `Content-Type`: a successfully inspected framed response whose response
    /// type is absent or relabeled must still be rewritten. gRPC-Web
    /// translated responses remain excluded because `grpc_web` re-frames the
    /// body before this transform could run.
    fn grpc_transform_applies(&self, ctx: &RequestContext, _content_type: Option<&str>) -> bool {
        self.needs_body_transform
            && self.grpc_inspection_applies(ctx)
            && !crate::plugins::grpc_web::request_is_grpc_web_translated(ctx)
    }

    /// Inspect a buffered native-gRPC response body for an enrolled method.
    fn inspect_grpc_response(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        let Some(grpc) = self.grpc.as_ref() else {
            return PluginResult::Continue;
        };
        let method_path = Self::grpc_method_path(ctx).into_owned();
        if !grpc.enrolls(&method_path) {
            // Never inspect a method the operator did not enroll: its message
            // type is unknown, so any decode would be a guess.
            return PluginResult::Continue;
        }

        // An enrolled method whose descriptor this node could not load has a
        // policy but no way to apply it, which is exactly the fail-closed case.
        if grpc.dependency_unavailable {
            return self.respond_to_uninspectable(
                ctx,
                "grpc_descriptor_unavailable",
                "configured protobuf descriptor dependency is unavailable",
            );
        }
        let Some(method) = grpc.method(&method_path) else {
            return self.respond_to_uninspectable(
                ctx,
                "grpc_descriptor_unavailable",
                "configured protobuf descriptor dependency is unavailable",
            );
        };

        if body.len() > self.max_scan_bytes {
            return self.respond_to_uninspectable(
                ctx,
                "body_exceeds_max_scan_bytes",
                "response body exceeds max_scan_bytes",
            );
        }
        // Content governance stays scoped to successful responses; a gRPC
        // error is carried by trailers, not by a governed message.
        if !(200..300).contains(&response_status) {
            return PluginResult::Continue;
        }
        // A trailers-only response carries no message to inspect.
        if body.is_empty() {
            return PluginResult::Continue;
        }

        let encoding = grpc_message_encoding(response_headers);
        let scan = match scan_grpc_body(body, method, grpc, encoding, self.max_scan_bytes) {
            Ok(scan) => scan,
            Err(error) => {
                let (reason, detail) = error.describe();
                return self.respond_to_uninspectable(ctx, reason, detail);
            }
        };

        // Length policy covers the ordered aggregate of governed selected
        // strings as well as each fragment, so a limit cannot be split across
        // server-streaming frames.
        let mut length_texts: Vec<&str> = scan.scanned.iter().map(String::as_str).collect();
        if !scan.aggregate.is_empty() {
            length_texts.push(scan.aggregate.as_str());
        }
        if let Some(reason) = self.check_completion_length(&length_texts) {
            match self.action {
                GuardAction::Reject | GuardAction::Redact => {
                    Self::mark_rejected(ctx, reason.clone());
                    return PluginResult::Reject {
                        status_code: 502,
                        body: format!(
                            r#"{{"error":"AI response guard: {}"}}"#,
                            escape_json_string(&reason)
                        ),
                        headers: HashMap::new(),
                    };
                }
                GuardAction::Warn => {
                    merge_metadata_list(ctx, "ai_response_guard_warning", &reason);
                }
            }
        }

        // This instance's exact residual-verified redaction output: size,
        // framing, decode, and length rules ran above; detection would only
        // re-find the placeholders the redactor wrote.
        if self.has_verified_redaction(
            ctx,
            body,
            Some(Self::grpc_redaction_label(response_headers)),
        ) {
            return PluginResult::Continue;
        }
        let detected = self.detect_grpc_matches(&scan);
        if detected.is_empty() {
            return PluginResult::Continue;
        }

        if self.action == GuardAction::Redact {
            if crate::plugins::grpc_web::request_is_grpc_web_translated(ctx) {
                // The gRPC-Web transform re-frames the body before this
                // plugin's transform would run, so a protobuf redaction can
                // never reach the bytes the client receives.
                return self.respond_to_uninspectable(
                    ctx,
                    "grpc_web_translation_blocks_redaction",
                    "gRPC-Web translated responses cannot be redacted in protobuf form",
                );
            }
            // Map keys and matches that exist only across string/frame
            // boundaries are matchable but not rewritable in any one scalar.
            let key_match = !self.detect_matches(&scan.map_keys).is_empty();
            let cross_boundary_only = self.grpc_match_only_across_boundaries(&scan);
            // This preflight builds a COMPLETE would-be client-visible body
            // during INSPECTION, before the transform phase has reserved
            // anything. Building it against nothing would leave a full-size
            // attacker-shaped replacement resident beside the response body with
            // no charge covering it, which is the aggregate-bound bypass this
            // advisory closes. So a window sized to THIS response's retained
            // ceiling is reserved first and released as soon as the preflight is
            // done — the same shape `redact_sse_leaves_residual` uses, and the
            // same documented two-ceiling peak. A budget that cannot admit the
            // window is a capacity REFUSAL, not residual restricted content
            // (GHSA-pwcm-6rh8-f2gh).
            let redaction_verified =
                match crate::proxy::response_buffer_budget::ResponseTransformWindow::open(
                    ctx.retained_response_body_ceiling(),
                ) {
                    Some(window) => {
                        let rewritten = self.redacted_grpc_body(
                            ctx,
                            response_headers,
                            body,
                            window.window_bytes(),
                        );
                        let verified = rewritten.is_some();
                        // The candidate is released BEFORE the window is, so the
                        // charge covers it for its whole lifetime.
                        drop(rewritten);
                        drop(window);
                        verified
                    }
                    None => {
                        ctx.mark_buffered_response_capacity_refusal_pending();
                        return PluginResult::Continue;
                    }
                };
            if key_match || cross_boundary_only || !redaction_verified {
                debug!(
                    "ai_response_guard: gRPC redaction leaves residual content, rejecting response"
                );
                let types_json: Vec<String> = detected
                    .iter()
                    .map(|t| format!("\"{}\"", escape_json_string(t)))
                    .collect();
                Self::mark_rejected(ctx, detected.join(","));
                return PluginResult::Reject {
                    status_code: 502,
                    body: format!(
                        r#"{{"error":"AI response blocked by content guard","detected_types":[{}],"message":"Response contains restricted content that could not be redacted before delivery."}}"#,
                        types_json.join(","),
                    ),
                    headers: HashMap::new(),
                };
            }
        }

        self.respond_to_detection(ctx, response_status, &detected)
    }

    /// Detect matches against each governed string and the ordered aggregate of
    /// selected strings (plus matchable-but-unrewritable map keys).
    fn detect_grpc_matches(&self, scan: &GrpcScan) -> Vec<String> {
        let mut candidates: Vec<&str> = scan.scanned.iter().map(String::as_str).collect();
        if !scan.aggregate.is_empty() {
            candidates.push(scan.aggregate.as_str());
        }
        candidates.extend(scan.map_keys.iter().map(String::as_str));
        self.detect_matches(&candidates)
    }

    /// True when detection fires only on the ordered aggregate of selected
    /// strings — a match that cannot be rewritten inside any one scalar.
    fn grpc_match_only_across_boundaries(&self, scan: &GrpcScan) -> bool {
        if scan.aggregate.is_empty() {
            return false;
        }
        let aggregate_hits = self.detect_matches(&[scan.aggregate.as_str()]);
        if aggregate_hits.is_empty() {
            return false;
        }
        self.detect_matches(&scan.scanned).is_empty()
    }

    /// Produce the redacted gRPC wire body, or `None` when the redaction could
    /// not be applied and *verified* end to end.
    ///
    /// Verification is deliberately a full round trip: rewrite, re-encode
    /// (re-compressing frames that arrived compressed), re-parse the produced
    /// wire bytes, re-decode, and re-scan with the same selected-field and
    /// aggregate semantics used at inspection time. Only a body that comes
    /// back clean is returned, so a partial rewrite can never be reported as
    /// redacted.
    fn redacted_grpc_body(
        &self,
        ctx: &RequestContext,
        response_headers: &HashMap<String, String>,
        body: &[u8],
        ceiling: usize,
    ) -> Option<Vec<u8>> {
        let grpc = self.grpc.as_ref()?;
        let method = grpc.method(&Self::grpc_method_path(ctx))?;
        if body.is_empty() || body.len() > self.max_scan_bytes {
            return None;
        }
        let encoding = grpc_message_encoding(response_headers);
        let max_bytes = grpc.max_message_bytes;
        let frames = parse_grpc_frames(
            body,
            encoding,
            max_bytes,
            grpc.max_messages,
            self.max_scan_bytes,
        )
        .ok()?;

        // Frames accumulate into a ceiling-bounded sink, so a redaction that
        // expands the wire representation past what the transform phase reserved
        // is refused WHILE it is being built (GHSA-pwcm-6rh8-f2gh).
        use crate::proxy::response_buffer_budget::BoundedResponseBodySink;
        let mut rewritten = BoundedResponseBodySink::with_ceiling(ceiling);
        // The decoded message tree is live beside the rewritten bytes built
        // so far; charge it (in serialized units, its payload size) against
        // the same window before decoding it (#6657).
        let mut ledger = LiveCapacityLedger::new(ceiling);
        let mut changed = false;
        let redaction = RedactionBudget::for_response(body.len(), ceiling);
        for frame in &frames {
            let payload = frame.payload.as_ref();
            if !ledger.restate(rewritten.len()) || !ledger.try_charge(payload.len()) {
                return None;
            }
            let mut message = DynamicMessage::decode(method.descriptor.clone(), payload).ok()?;
            let mut budget = GrpcWalkBudget::default();
            let mut redact = |text: &str| -> String { self.redact_text(text, &redaction) };
            let mutated = match method.text_fields.as_deref() {
                None => redact_strings(&mut message, &mut budget, &mut redact),
                Some(paths) => redact_paths(&mut message, paths, &mut budget, &mut redact),
            };
            changed |= mutated.ok()?;
            if redaction.is_exhausted() {
                return None;
            }
            if !push_reframed_grpc_message(&mut rewritten, &message, frame.compressed, max_bytes) {
                return None;
            }
        }
        if !changed {
            return None;
        }
        let rewritten = rewritten.finish()?;

        // The re-verify scan re-parses the candidate beside the candidate
        // itself; charge a second candidate-sized allocation before running
        // it so the pair stays inside the one window (#6657).
        if !ledger.restate(rewritten.len()) || !ledger.try_charge(rewritten.len()) {
            return None;
        }
        // Re-verify against the exact bytes the client would receive, using the
        // same selected-field surface and aggregate matching as inspection.
        // This instance's own placeholders are stripped first, exactly as the
        // HTTP residual verifier does: a rule whose name matches its own regex
        // (`name: draft, regex: draft`) renders `[REDACTED:draft]`, which is
        // text the redactor wrote, not residual upstream content.
        let verify_scan =
            scan_grpc_body(&rewritten, method, grpc, encoding, self.max_scan_bytes).ok()?;
        (!self.grpc_scan_has_residual(&verify_scan, ledger.room())).then_some(rewritten)
    }

    /// Placeholder-aware residual detection over a re-decoded gRPC candidate:
    /// every governed string and the ordered aggregate, each with this
    /// instance's rendered placeholders removed under `room` (a strip that
    /// cannot fit is residual, fail closed). Map keys are never rewritten, so
    /// they cannot hold a placeholder this instance wrote and are checked as
    /// delivered.
    fn grpc_scan_has_residual(&self, scan: &GrpcScan, room: usize) -> bool {
        let aggregate = (!scan.aggregate.is_empty()).then_some(scan.aggregate.as_str());
        scan.scanned
            .iter()
            .map(String::as_str)
            .chain(aggregate)
            .any(|text| {
                !matches!(
                    self.text_residual_bounded(text.as_bytes(), room),
                    Some(false)
                )
            })
            || scan.map_keys.iter().any(|key| self.has_finding(key))
    }

    /// Digest label binding a verified gRPC redaction to the message encoding
    /// its frames were verified under. The native-gRPC contract is selected by
    /// request flavor and `grpc-encoding`, never by the response media type.
    fn grpc_redaction_label(response_headers: &HashMap<String, String>) -> &'static str {
        match grpc_message_encoding(response_headers) {
            GrpcMessageEncoding::Identity => "application/grpc;encoding=identity",
            GrpcMessageEncoding::Gzip => "application/grpc;encoding=gzip",
            GrpcMessageEncoding::Unsupported => "application/grpc;encoding=unsupported",
        }
    }
}

/// True when a response `Content-Type` is native gRPC or gRPC-Web framing.
///
/// Delegates to the shared classifier every sibling AI plugin uses, so this
/// stays aligned with the H1/H2/H3 paths. Allocation-free.
///
/// Native gRPC alone is not enough here: a gRPC-Web response body is the same
/// length-prefixed frame grammar (optionally base64-armored), and it is the
/// representation an `ai_response_guard` on a mixed route actually meets —
/// `grpc_web`'s `after_proxy` relabels every translated response to
/// `application/grpc-web*` before `on_response_body` runs.
fn is_framed_grpc_content_type(content_type: &str) -> bool {
    crate::plugins::utils::body_transform::is_framed_grpc_content_type(content_type)
}

/// Whether these buffered response bytes are gRPC framing rather than the
/// JSON/SSE/text document model this plugin's non-gRPC paths assume.
///
/// The live `content-type` cannot answer this alone. `grpc_web`'s `after_proxy`
/// rewrites it, and an ordinary header rule may relabel or strip it outright, so
/// the resolution mirrors
/// [`crate::plugins::response_representation::effective_response_media_type`]:
/// the live label, then the pristine backend label stamped before any response
/// hook ran, then a total frame parse under the one grammar the client's
/// representation admits. The parse is structural, never a sniff, so a genuine
/// bare JSON document on a gRPC-Web request stays claimed and inspectable.
fn response_is_grpc_framed(ctx: &RequestContext, content_type: Option<&str>, body: &[u8]) -> bool {
    if content_type.is_some_and(is_framed_grpc_content_type) {
        return true;
    }
    if ctx
        .metadata
        .get(crate::proxy::ORIGINAL_RESPONSE_CONTENT_TYPE_METADATA_KEY)
        .map(String::as_str)
        .is_some_and(is_framed_grpc_content_type)
    {
        return true;
    }
    let Some(representation) = crate::plugins::grpc_web::client_grpc_framing_representation(ctx)
    else {
        return false;
    };
    crate::plugins::grpc_web::bytes_are_complete_grpc_frames(body, representation)
}

/// Bounded walk accounting shared by every protobuf traversal.
struct GrpcWalkBudget {
    depth: usize,
    nodes: usize,
}

impl Default for GrpcWalkBudget {
    fn default() -> Self {
        Self {
            depth: 0,
            nodes: GRPC_MAX_MESSAGE_NODES,
        }
    }
}

impl GrpcWalkBudget {
    fn enter(&mut self) -> Result<(), ()> {
        if self.depth >= GRPC_MAX_MESSAGE_DEPTH {
            return Err(());
        }
        self.depth += 1;
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn charge(&mut self) -> Result<(), ()> {
        if self.nodes == 0 {
            return Err(());
        }
        self.nodes -= 1;
        Ok(())
    }
}

/// Strings harvested from one decoded protobuf message tree when the method
/// does not restrict the scan with `text_fields`.
#[derive(Default)]
struct GrpcStrings {
    /// Every string *value* in the tree.
    texts: Vec<String>,
    /// Every protobuf map key of string type. Matchable, never rewritable —
    /// the same limitation JSON object member names have.
    map_keys: Vec<String>,
}

/// Everything one buffered gRPC response contributed to the scan.
struct GrpcScan {
    /// Strings the configured contract actually scans and may rewrite, in
    /// encounter order across frames.
    scanned: Vec<String>,
    /// Ordered concatenation of [`Self::scanned`]. Detection and length policy
    /// treat this as a second surface so a match or limit split across frames
    /// cannot hide between scalars.
    aggregate: String,
    /// Protobuf map keys governed by this scan. Present only when `text_fields`
    /// is omitted (whole-message governance); detection covers them but
    /// redaction cannot rewrite them. Empty when `text_fields` scopes the scan.
    map_keys: Vec<String>,
}

/// Why a governed gRPC response could not be inspected.
#[derive(Clone, Copy)]
enum GrpcScanError {
    Framing(GrpcFramingError),
    DecodeFailed,
    WalkBudget,
    UnknownFields,
}

impl GrpcScanError {
    fn describe(self) -> (&'static str, &'static str) {
        match self {
            Self::Framing(error) => error.describe(),
            Self::DecodeFailed => (
                "grpc_message_decode_failed",
                "response protobuf message does not match the configured type",
            ),
            Self::WalkBudget => (
                "grpc_message_exceeds_walk_budget",
                "response protobuf message exceeds the inspection walk budget",
            ),
            Self::UnknownFields => (
                "grpc_message_has_unknown_fields",
                "response protobuf message carries fields outside the configured descriptor",
            ),
        }
    }
}

/// Decode every frame of a governed gRPC response and harvest its strings.
///
/// The structural walk always covers the whole message tree — bounding it and
/// proving there are no undecodable unknown fields — even when `text_fields`
/// narrows what is scanned and rewritten. Known extension values are walked
/// exactly like ordinary known fields. When `text_fields` is set, only those
/// selected string scalars are collected; out-of-scope strings and map keys
/// are neither cloned nor fed to detection.
fn scan_grpc_body(
    body: &[u8],
    method: &GrpcMethodInspection,
    grpc: &GrpcInspection,
    encoding: GrpcMessageEncoding,
    max_scan_bytes: usize,
) -> Result<GrpcScan, GrpcScanError> {
    let max_bytes = grpc.max_message_bytes;
    let frames = parse_grpc_frames(body, encoding, max_bytes, grpc.max_messages, max_scan_bytes)
        .map_err(GrpcScanError::Framing)?;

    let mut scanned: Vec<String> = Vec::new();
    let mut map_keys: Vec<String> = Vec::new();
    for frame in &frames {
        let payload = frame.payload.as_ref();
        let message = DynamicMessage::decode(method.descriptor.clone(), payload)
            .map_err(|_| GrpcScanError::DecodeFailed)?;
        match method.text_fields.as_deref() {
            None => {
                let mut strings = GrpcStrings::default();
                let mut budget = GrpcWalkBudget::default();
                collect_strings(&message, &mut strings, &mut budget)
                    .map_err(|_| GrpcScanError::WalkBudget)?;
                let mut unknown_budget = GrpcWalkBudget::default();
                if has_unknown_fields(&message, &mut unknown_budget) {
                    // Unknown fields carry bytes this contract cannot decode, so a
                    // clean scan of the known fields would not be evidence.
                    return Err(GrpcScanError::UnknownFields);
                }
                scanned.extend(strings.texts);
                map_keys.extend(strings.map_keys);
            }
            Some(paths) => {
                // Bound the complete tree without harvesting out-of-scope
                // strings. `text_fields` cannot select map keys, so map-key
                // matches stay out of detection for a scoped enrollment.
                let mut budget = GrpcWalkBudget::default();
                charge_message_tree(&message, &mut budget)
                    .map_err(|_| GrpcScanError::WalkBudget)?;
                let mut unknown_budget = GrpcWalkBudget::default();
                if has_unknown_fields(&message, &mut unknown_budget) {
                    return Err(GrpcScanError::UnknownFields);
                }
                let mut budget = GrpcWalkBudget::default();
                collect_paths(&message, paths, &mut scanned, &mut budget)
                    .map_err(|_| GrpcScanError::WalkBudget)?;
            }
        }
    }

    let aggregate = scanned.concat();
    Ok(GrpcScan {
        scanned,
        aggregate,
        map_keys,
    })
}

/// One parsed gRPC length-prefixed frame with its payload in identity form.
struct GrpcFrame<'a> {
    /// Whether the frame arrived compressed. Preserved so a redacted rewrite
    /// keeps the wire shape the negotiated `grpc-encoding` promises.
    compressed: bool,
    payload: Cow<'a, [u8]>,
}

/// Message encoding negotiated for this response, from `grpc-encoding`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GrpcMessageEncoding {
    Identity,
    Gzip,
    /// An encoding this plugin cannot decode. Only reachable when a frame
    /// actually sets its compressed flag.
    Unsupported,
}

/// Why a gRPC body could not be framed within the configured bounds.
#[derive(Clone, Copy)]
enum GrpcFramingError {
    Malformed,
    MessageTooLarge,
    DecodedTooLarge,
    TooManyMessages,
    UnsupportedEncoding,
}

impl GrpcFramingError {
    fn describe(self) -> (&'static str, &'static str) {
        match self {
            Self::Malformed => (
                "grpc_framing_malformed",
                "response gRPC framing is malformed or truncated",
            ),
            Self::MessageTooLarge => (
                "grpc_message_too_large",
                "a gRPC message exceeds the configured max_message_bytes",
            ),
            Self::DecodedTooLarge => (
                "grpc_decoded_exceeds_max_scan_bytes",
                "aggregate decoded gRPC payload exceeds max_scan_bytes",
            ),
            Self::TooManyMessages => (
                "grpc_too_many_messages",
                "the gRPC response exceeds the configured max_messages",
            ),
            Self::UnsupportedEncoding => (
                "grpc_unsupported_message_encoding",
                "the gRPC message encoding is not supported",
            ),
        }
    }
}

fn grpc_message_encoding(response_headers: &HashMap<String, String>) -> GrpcMessageEncoding {
    let Some(value) = response_headers.get("grpc-encoding") else {
        return GrpcMessageEncoding::Identity;
    };
    let value = value.trim();
    if value.is_empty() || value.eq_ignore_ascii_case("identity") {
        GrpcMessageEncoding::Identity
    } else if value.eq_ignore_ascii_case("gzip") {
        GrpcMessageEncoding::Gzip
    } else {
        GrpcMessageEncoding::Unsupported
    }
}

/// Parse a buffered gRPC body into its complete length-prefixed frames.
///
/// Every frame must be complete: a truncated trailing frame, a stray trailing
/// byte, or an unrecognized compressed-flag value is malformed rather than
/// "inspect what we have". The per-message ceiling, the frame-count cap, and
/// an aggregate decoded/decompressed payload ceiling (`max_scan_bytes`) are
/// all enforced before any further inspection work.
fn parse_grpc_frames(
    body: &[u8],
    encoding: GrpcMessageEncoding,
    max_message_bytes: usize,
    max_messages: usize,
    max_scan_bytes: usize,
) -> Result<Vec<GrpcFrame<'_>>, GrpcFramingError> {
    let mut frames = Vec::new();
    let mut offset = 0usize;
    let mut decoded_total = 0usize;
    while offset < body.len() {
        if body.len() - offset < 5 {
            return Err(GrpcFramingError::Malformed);
        }
        let flag = body[offset];
        if flag > 1 {
            return Err(GrpcFramingError::Malformed);
        }
        let length = u32::from_be_bytes([
            body[offset + 1],
            body[offset + 2],
            body[offset + 3],
            body[offset + 4],
        ]) as usize;
        offset += 5;
        if length > max_message_bytes {
            return Err(GrpcFramingError::MessageTooLarge);
        }
        if body.len() - offset < length {
            return Err(GrpcFramingError::Malformed);
        }
        let raw = &body[offset..offset + length];
        offset += length;
        if frames.len() >= max_messages {
            return Err(GrpcFramingError::TooManyMessages);
        }
        let payload = if flag == 1 {
            match encoding {
                GrpcMessageEncoding::Gzip => {
                    // Never inflate past what the aggregate `max_scan_bytes`
                    // budget could still admit. Bytes above it are rejected
                    // below no matter what they decompress to, so inflating to
                    // the (independently configurable, potentially much larger)
                    // per-message ceiling first is pure amplification: a small
                    // compressed frame would materialize `max_message_bytes` of
                    // heap only to be discarded.
                    let remaining = max_scan_bytes.saturating_sub(decoded_total);
                    let scan_budget_binds = remaining < max_message_bytes;
                    let inflate_limit = max_message_bytes.min(remaining);
                    match decompress_grpc_gzip(raw, inflate_limit) {
                        Ok(payload) => Cow::Owned(payload),
                        // Attribute the refusal to whichever ceiling actually
                        // bound this frame, so the fail-closed reason stays
                        // truthful.
                        Err(GrpcFramingError::MessageTooLarge) if scan_budget_binds => {
                            return Err(GrpcFramingError::DecodedTooLarge);
                        }
                        Err(error) => return Err(error),
                    }
                }
                GrpcMessageEncoding::Identity | GrpcMessageEncoding::Unsupported => {
                    return Err(GrpcFramingError::UnsupportedEncoding);
                }
            }
        } else {
            Cow::Borrowed(raw)
        };
        decoded_total = decoded_total.saturating_add(payload.len());
        if decoded_total > max_scan_bytes {
            return Err(GrpcFramingError::DecodedTooLarge);
        }
        frames.push(GrpcFrame {
            compressed: flag == 1,
            payload,
        });
    }
    Ok(frames)
}

/// Bounded gzip inflate for one gRPC message. The ceiling is enforced while
/// reading so a compression bomb cannot allocate past it; the caller passes the
/// tighter of the per-message ceiling and the remaining aggregate scan budget,
/// then re-labels the refusal to whichever bound applied. The compressed
/// payload must be exactly one fully consumed gzip member: trailing garbage
/// and concatenated additional members are rejected.
fn decompress_grpc_gzip(
    payload: &[u8],
    max_decompressed_bytes: usize,
) -> Result<Vec<u8>, GrpcFramingError> {
    // Use `bufread::GzDecoder` (not `read::GzDecoder`): the read variant wraps
    // a `BufReader` and may pull past the first member's trailer into its
    // internal buffer, which would make a leftover-slice check miss trailing
    // garbage or a second concatenated member.
    let mut decoder = GzDecoder::new(payload);
    let mut decompressed = Vec::with_capacity(payload.len().min(max_decompressed_bytes));
    let mut buffer = [0u8; 8192];
    loop {
        let read = decoder
            .read(&mut buffer)
            .map_err(|_| GrpcFramingError::Malformed)?;
        if read == 0 {
            break;
        }
        if decompressed.len().saturating_add(read) > max_decompressed_bytes {
            return Err(GrpcFramingError::MessageTooLarge);
        }
        decompressed.extend_from_slice(&buffer[..read]);
    }
    // First member (header + deflate + trailer/CRC) was fully validated.
    // Recover the exact unconsumed input; any remainder is trailing garbage
    // or another concatenated member and must not be silently ignored.
    if !decoder.into_inner().is_empty() {
        return Err(GrpcFramingError::Malformed);
    }
    Ok(decompressed)
}

/// Bytes of the gRPC frame header: one compressed flag plus a 4-byte
/// big-endian message length.
const GRPC_FRAME_HEADER_BYTES: usize = 5;

/// Re-frame one redacted protobuf message directly INTO the bounded output,
/// re-compressing when the source frame was compressed so the response stays
/// consistent with its `grpc-encoding`.
///
/// Every byte is constructed inside a bound. The uncompressed case never builds
/// a payload buffer at all: the encoded length is known before encoding, so the
/// per-message limit is checked first, the room is reserved in the output, and
/// `prost` writes the message straight into it. The compressed case must know
/// the gzip member's length before it can write the frame header, so the payload
/// and its member are materialised — but each inside a sink bounded by the
/// per-message limit and by the room this frame has left, never as an unbounded
/// `Vec` (GHSA-pwcm-6rh8-f2gh).
///
/// `false` means the message could not be framed within those bounds; the caller
/// abandons the whole redaction rather than emitting a partial wire body.
fn push_reframed_grpc_message(
    out: &mut crate::proxy::response_buffer_budget::BoundedResponseBodySink,
    message: &DynamicMessage,
    compress: bool,
    max_bytes: usize,
) -> bool {
    use crate::proxy::response_buffer_budget::BoundedResponseBodySink;

    let encoded_len = message.encoded_len();
    if encoded_len > max_bytes {
        return false;
    }
    let Some(room) = out
        .ceiling()
        .checked_sub(out.len())
        .and_then(|left| left.checked_sub(GRPC_FRAME_HEADER_BYTES))
    else {
        return false;
    };

    if !compress {
        let Ok(length) = u32::try_from(encoded_len) else {
            return false;
        };
        if encoded_len > room {
            return false;
        }
        let mut header = [0u8; GRPC_FRAME_HEADER_BYTES];
        header[1..].copy_from_slice(&length.to_be_bytes());
        if !out.push(&header) {
            return false;
        }
        return out.append_with(encoded_len, |buffer| message.encode(buffer));
    }

    // The compressed branch needs the encoded message before it can be deflated,
    // so the preimage is one MESSAGE (already bounded by `max_bytes` above), not
    // a would-be complete replacement, and it is itself built through a sink
    // sized to exactly that length.
    let mut payload = BoundedResponseBodySink::with_ceiling(encoded_len);
    if !payload.append_with(encoded_len, |buffer| message.encode(buffer)) {
        return false;
    }
    let Some(payload) = payload.finish() else {
        return false;
    };
    let mut compressed = BoundedResponseBodySink::with_ceiling(room);
    {
        let mut encoder = GzEncoder::new(&mut compressed, flate2::Compression::default());
        if encoder.write_all(&payload).is_err() || encoder.finish().is_err() {
            return false;
        }
    }
    let Some(compressed) = compressed.finish() else {
        return false;
    };
    let Ok(length) = u32::try_from(compressed.len()) else {
        return false;
    };
    let mut header = [0u8; GRPC_FRAME_HEADER_BYTES];
    header[0] = 1;
    header[1..].copy_from_slice(&length.to_be_bytes());
    out.push(&header) && out.push(&compressed)
}

/// Collect every string value and string map key reachable from `message`,
/// including known extension values.
fn collect_strings(
    message: &DynamicMessage,
    strings: &mut GrpcStrings,
    budget: &mut GrpcWalkBudget,
) -> Result<(), ()> {
    budget.enter()?;
    for (_, value) in message.fields() {
        collect_value(value, strings, budget)?;
    }
    for (_, value) in message.extensions() {
        collect_value(value, strings, budget)?;
    }
    budget.leave();
    Ok(())
}

fn collect_value(
    value: &ProtobufValue,
    strings: &mut GrpcStrings,
    budget: &mut GrpcWalkBudget,
) -> Result<(), ()> {
    budget.charge()?;
    match value {
        ProtobufValue::String(text) => strings.texts.push(text.clone()),
        ProtobufValue::Message(message) => collect_strings(message, strings, budget)?,
        ProtobufValue::List(items) => {
            for item in items {
                collect_value(item, strings, budget)?;
            }
        }
        ProtobufValue::Map(entries) => {
            for (key, entry) in entries {
                if let MapKey::String(key) = key {
                    strings.map_keys.push(key.clone());
                }
                collect_value(entry, strings, budget)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Charge the walk budget across the whole message tree without collecting
/// string values. Used when `text_fields` already scopes which scalars are
/// harvested, so out-of-scope clones are not paid for just to discard them.
fn charge_message_tree(message: &DynamicMessage, budget: &mut GrpcWalkBudget) -> Result<(), ()> {
    budget.enter()?;
    for (_, value) in message.fields() {
        charge_value(value, budget)?;
    }
    for (_, value) in message.extensions() {
        charge_value(value, budget)?;
    }
    budget.leave();
    Ok(())
}

fn charge_value(value: &ProtobufValue, budget: &mut GrpcWalkBudget) -> Result<(), ()> {
    budget.charge()?;
    match value {
        ProtobufValue::Message(message) => charge_message_tree(message, budget)?,
        ProtobufValue::List(items) => {
            for item in items {
                charge_value(item, budget)?;
            }
        }
        ProtobufValue::Map(entries) => {
            for entry in entries.values() {
                charge_value(entry, budget)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Whether any message in the tree carries fields outside the descriptor.
///
/// Budget exhaustion answers "cannot prove absence", which keeps the caller
/// fail-closed rather than optimistic. Known extension values are recursed
/// exactly like ordinary fields so an unknown nested under an extension cannot
/// hide.
fn has_unknown_fields(message: &DynamicMessage, budget: &mut GrpcWalkBudget) -> bool {
    if budget.enter().is_err() {
        return true;
    }
    if message.unknown_fields().next().is_some() {
        return true;
    }
    for (_, value) in message.fields() {
        if value_has_unknown_fields(value, budget) {
            return true;
        }
    }
    for (_, value) in message.extensions() {
        if value_has_unknown_fields(value, budget) {
            return true;
        }
    }
    budget.leave();
    false
}

fn value_has_unknown_fields(value: &ProtobufValue, budget: &mut GrpcWalkBudget) -> bool {
    if budget.charge().is_err() {
        return true;
    }
    match value {
        ProtobufValue::Message(message) => has_unknown_fields(message, budget),
        ProtobufValue::List(items) => items
            .iter()
            .any(|item| value_has_unknown_fields(item, budget)),
        ProtobufValue::Map(entries) => entries
            .values()
            .any(|entry| value_has_unknown_fields(entry, budget)),
        _ => false,
    }
}

/// Collect only the string values addressed by the configured dotted paths.
fn collect_paths(
    message: &DynamicMessage,
    paths: &[Vec<String>],
    texts: &mut Vec<String>,
    budget: &mut GrpcWalkBudget,
) -> Result<(), ()> {
    for path in paths {
        collect_path(message, path, texts, budget)?;
    }
    Ok(())
}

fn collect_path(
    message: &DynamicMessage,
    path: &[String],
    texts: &mut Vec<String>,
    budget: &mut GrpcWalkBudget,
) -> Result<(), ()> {
    budget.enter()?;
    let Some((segment, rest)) = path.split_first() else {
        budget.leave();
        return Ok(());
    };
    let Some(field) = message.descriptor().get_field_by_name(segment) else {
        budget.leave();
        return Ok(());
    };
    if !message.has_field(&field) {
        budget.leave();
        return Ok(());
    }
    collect_path_value(message.get_field(&field).as_ref(), rest, texts, budget)?;
    budget.leave();
    Ok(())
}

fn collect_path_value(
    value: &ProtobufValue,
    rest: &[String],
    texts: &mut Vec<String>,
    budget: &mut GrpcWalkBudget,
) -> Result<(), ()> {
    budget.charge()?;
    match value {
        ProtobufValue::List(items) => {
            for item in items {
                collect_path_value(item, rest, texts, budget)?;
            }
        }
        ProtobufValue::String(text) if rest.is_empty() => texts.push(text.clone()),
        ProtobufValue::Message(message) if !rest.is_empty() => {
            collect_path(message, rest, texts, budget)?;
        }
        _ => {}
    }
    Ok(())
}

/// Rewrite every string value in the tree, including known extensions.
/// Returns whether anything changed.
fn redact_strings(
    message: &mut DynamicMessage,
    budget: &mut GrpcWalkBudget,
    redact: &mut impl FnMut(&str) -> String,
) -> Result<bool, ()> {
    budget.enter()?;
    let mut changed = false;
    for (_, value) in message.fields_mut() {
        changed |= redact_value(value, budget, redact)?;
    }
    for (_, value) in message.extensions_mut() {
        changed |= redact_value(value, budget, redact)?;
    }
    budget.leave();
    Ok(changed)
}

fn redact_value(
    value: &mut ProtobufValue,
    budget: &mut GrpcWalkBudget,
    redact: &mut impl FnMut(&str) -> String,
) -> Result<bool, ()> {
    budget.charge()?;
    let mut changed = false;
    match value {
        ProtobufValue::String(text) => {
            let replacement = redact(text.as_str());
            if &replacement != text {
                *text = replacement;
                changed = true;
            }
        }
        ProtobufValue::Message(message) => {
            changed |= redact_strings(message, budget, redact)?;
        }
        ProtobufValue::List(items) => {
            for item in items {
                changed |= redact_value(item, budget, redact)?;
            }
        }
        ProtobufValue::Map(entries) => {
            for entry in entries.values_mut() {
                changed |= redact_value(entry, budget, redact)?;
            }
        }
        _ => {}
    }
    Ok(changed)
}

/// Rewrite only the string values addressed by the configured dotted paths.
fn redact_paths(
    message: &mut DynamicMessage,
    paths: &[Vec<String>],
    budget: &mut GrpcWalkBudget,
    redact: &mut impl FnMut(&str) -> String,
) -> Result<bool, ()> {
    let mut changed = false;
    for path in paths {
        changed |= redact_path(message, path, budget, redact)?;
    }
    Ok(changed)
}

fn redact_path(
    message: &mut DynamicMessage,
    path: &[String],
    budget: &mut GrpcWalkBudget,
    redact: &mut impl FnMut(&str) -> String,
) -> Result<bool, ()> {
    budget.enter()?;
    let Some((segment, rest)) = path.split_first() else {
        budget.leave();
        return Ok(false);
    };
    let Some(field) = message.descriptor().get_field_by_name(segment) else {
        budget.leave();
        return Ok(false);
    };
    if !message.has_field(&field) {
        budget.leave();
        return Ok(false);
    }
    let changed = redact_path_value(message.get_field_mut(&field), rest, budget, redact)?;
    budget.leave();
    Ok(changed)
}

fn redact_path_value(
    value: &mut ProtobufValue,
    rest: &[String],
    budget: &mut GrpcWalkBudget,
    redact: &mut impl FnMut(&str) -> String,
) -> Result<bool, ()> {
    budget.charge()?;
    let mut changed = false;
    match value {
        ProtobufValue::List(items) => {
            for item in items {
                changed |= redact_path_value(item, rest, budget, redact)?;
            }
        }
        ProtobufValue::String(text) if rest.is_empty() => {
            let replacement = redact(text.as_str());
            if &replacement != text {
                *text = replacement;
                changed = true;
            }
        }
        ProtobufValue::Message(message) if !rest.is_empty() => {
            changed |= redact_path(message, rest, budget, redact)?;
        }
        _ => {}
    }
    Ok(changed)
}

/// Parse the `grpc` config block. `Ok(None)` means no gRPC inspection at all.
fn parse_grpc_shape(config: &Value) -> Result<Option<GrpcShape>, String> {
    let Some(grpc) = config.get("grpc") else {
        return Ok(None);
    };
    if !grpc.is_object() {
        return Err("ai_response_guard: `grpc` must be an object".to_string());
    }
    grpc.as_object().map_or(Ok(()), |object| {
        crate::util::unknown_keys::reject_unknown_keys(
            object,
            "grpc",
            AI_RESPONSE_GUARD_GRPC_CONFIG_KEYS,
            "ai_response_guard: `grpc`: ",
        )
    })?;

    let descriptor_path = optional_string(grpc, "descriptor_path")?
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .ok_or_else(|| {
            "ai_response_guard: `grpc.descriptor_path` is required and must be a \
             non-empty string"
                .to_string()
        })?
        .to_string();

    let max_message_bytes = optional_positive_usize(grpc, "max_message_bytes")?
        .unwrap_or(DEFAULT_GRPC_MAX_MESSAGE_BYTES);
    if max_message_bytes > HARD_MAX_GRPC_MAX_MESSAGE_BYTES {
        return Err(format!(
            "ai_response_guard: `grpc.max_message_bytes` must be at most \
             {HARD_MAX_GRPC_MAX_MESSAGE_BYTES} (deployment hard maximum)"
        ));
    }
    let max_messages =
        optional_positive_usize(grpc, "max_messages")?.unwrap_or(DEFAULT_GRPC_MAX_MESSAGES);
    if max_messages > HARD_MAX_GRPC_MAX_MESSAGES {
        return Err(format!(
            "ai_response_guard: `grpc.max_messages` must be at most \
             {HARD_MAX_GRPC_MAX_MESSAGES} (deployment hard maximum)"
        ));
    }

    let Some(method_configs) = grpc.get("methods").and_then(Value::as_object) else {
        return Err(
            "ai_response_guard: `grpc.methods` is required and must be an object".to_string(),
        );
    };
    if method_configs.is_empty() {
        return Err(
            "ai_response_guard: `grpc.methods` must configure at least one method".to_string(),
        );
    }

    let mut methods: HashMap<String, GrpcMethodShape> = HashMap::new();
    for (method_path, method_config) in method_configs {
        let normalized = normalize_grpc_method_path(method_path)?;
        if !method_config.is_object() {
            return Err("ai_response_guard: a `grpc.methods` entry must be an object".to_string());
        }
        method_config.as_object().map_or(Ok(()), |object| {
            crate::util::unknown_keys::reject_unknown_keys(
                object,
                "grpc.methods",
                AI_RESPONSE_GUARD_GRPC_METHOD_KEYS,
                "ai_response_guard: `grpc.methods`: ",
            )
        })?;
        let response_type = optional_string(method_config, "response_type")?
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                "ai_response_guard: a `grpc.methods` entry requires a non-empty \
                 `response_type`"
                    .to_string()
            })?
            .to_string();
        let text_fields = parse_grpc_text_fields(method_config)?;
        let shape = GrpcMethodShape {
            response_type,
            text_fields,
        };
        if methods.insert(normalized, shape).is_some() {
            return Err(
                "ai_response_guard: a `grpc.methods` method path is configured more than once"
                    .to_string(),
            );
        }
    }

    Ok(Some(GrpcShape {
        descriptor_path,
        methods,
        max_message_bytes,
        max_messages,
    }))
}

/// Normalize a configured method key to the `/package.Service/Method` form the
/// request path and `grpc_full_method` metadata both resolve to.
///
/// Every dotted service segment and the method identifier must be a real
/// protobuf/gRPC identifier (`[A-Za-z_][A-Za-z0-9_]*`). Whitespace,
/// percent/query syntax, empty segments, invalid leading characters, and
/// extra slashes are rejected. An optional leading slash is normalized; a
/// duplicate after normalization is rejected by the caller.
fn normalize_grpc_method_path(method_path: &str) -> Result<String, String> {
    let trimmed = method_path.trim();
    if trimmed.is_empty() {
        return Err(
            "ai_response_guard: a `grpc.methods` key must be a non-empty method path".to_string(),
        );
    }
    // Reject whitespace interior to the path (trim only clears the edges) and
    // any percent/query/fragment syntax that is not part of a gRPC method path.
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || matches!(ch, '%' | '?' | '#' | '&' | '=' | '+' | ';'))
    {
        return Err(
            "ai_response_guard: a `grpc.methods` key must be a `/package.Service/Method` path"
                .to_string(),
        );
    }
    let normalized = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    let rest = &normalized[1..];
    let Some((service, method_name)) = rest.split_once('/') else {
        return Err(
            "ai_response_guard: a `grpc.methods` key must be a `/package.Service/Method` path"
                .to_string(),
        );
    };
    if service.is_empty()
        || method_name.is_empty()
        || method_name.contains('/')
        || !is_valid_grpc_service(service)
        || !is_valid_grpc_identifier(method_name)
    {
        return Err(
            "ai_response_guard: a `grpc.methods` key must be a `/package.Service/Method` path"
                .to_string(),
        );
    }
    Ok(normalized)
}

fn is_valid_grpc_service(service: &str) -> bool {
    service
        .split('.')
        .all(|segment| !segment.is_empty() && is_valid_grpc_identifier(segment))
}

fn is_valid_grpc_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first == '_' || first.is_ascii_alphabetic()) {
        return false;
    }
    chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

/// Parse and pre-split the optional `text_fields` dotted paths.
fn parse_grpc_text_fields(method_config: &Value) -> Result<Option<Vec<Vec<String>>>, String> {
    let Some(fields) = optional_string_vec(method_config, "text_fields")? else {
        return Ok(None);
    };
    if fields.is_empty() {
        return Err(
            "ai_response_guard: `grpc.methods` `text_fields` must not be empty".to_string(),
        );
    }
    let mut parsed = Vec::with_capacity(fields.len());
    let mut seen = HashSet::with_capacity(fields.len());
    for field in &fields {
        let segments: Vec<String> = field
            .split('.')
            .map(|part| part.trim().to_string())
            .collect();
        if segments.iter().any(String::is_empty) {
            return Err(
                "ai_response_guard: a `grpc.methods` `text_fields` entry must be a dotted \
                 field path with non-empty segments"
                    .to_string(),
            );
        }
        if segments.len() > GRPC_MAX_MESSAGE_DEPTH {
            return Err(
                "ai_response_guard: a `grpc.methods` `text_fields` path exceeds the maximum \
                 nesting depth"
                    .to_string(),
            );
        }
        // Compare the normalized dotted form so `"a.b"` and `" a.b "` collide
        // without echoing the configured path value into the diagnostic.
        let normalized = segments.join(".");
        if !seen.insert(normalized) {
            return Err(
                "ai_response_guard: a `grpc.methods` `text_fields` path is configured more \
                 than once"
                    .to_string(),
            );
        }
        parsed.push(segments);
    }
    Ok(Some(parsed))
}

/// The configured descriptor path, for mode-aware file dependency validation.
pub(crate) fn grpc_descriptor_path(config: &Value) -> Result<Option<String>, String> {
    Ok(parse_grpc_shape(config)?.map(|shape| shape.descriptor_path))
}

/// Load a `FileDescriptorSet` from disk. The boolean distinguishes
/// "absent/unreadable" (true) from "present but not a descriptor set" (false).
fn load_grpc_descriptor_pool_inner(path: &str) -> Result<DescriptorPool, (bool, String)> {
    let bytes = std::fs::read(path).map_err(|_| {
        (
            true,
            "ai_response_guard: failed to read protobuf descriptor file".to_string(),
        )
    })?;
    DescriptorPool::decode(bytes.as_slice()).map_err(|_| {
        (
            false,
            "ai_response_guard: failed to parse protobuf descriptor".to_string(),
        )
    })
}

/// Resolve every enrolled method against the pool, rejecting an unknown
/// response message type or a `text_fields` path that is not a string field.
fn resolve_grpc_shape(
    shape: &GrpcShape,
    pool: &DescriptorPool,
) -> Result<HashMap<String, GrpcMethodInspection>, String> {
    let mut resolved = HashMap::with_capacity(shape.methods.len());
    for (method_path, method) in &shape.methods {
        let descriptor = pool
            .get_message_by_name(&method.response_type)
            .ok_or_else(|| {
                "ai_response_guard: a `grpc.methods` `response_type` was not found in the \
                 descriptor"
                    .to_string()
            })?;
        if let Some(paths) = method.text_fields.as_ref() {
            for path in paths {
                resolve_text_field_path(&descriptor, path)?;
            }
        }
        let inspection = GrpcMethodInspection {
            descriptor,
            text_fields: method.text_fields.clone(),
        };
        resolved.insert(method_path.clone(), inspection);
    }
    Ok(resolved)
}

/// Verify a dotted path addresses a string field, walking singular/repeated
/// message fields on the way. Map fields are not addressable: their keys are
/// not rewritable, so an operator must not be able to claim coverage of one.
fn resolve_text_field_path(root: &MessageDescriptor, path: &[String]) -> Result<(), String> {
    let mut current = root.clone();
    for (index, segment) in path.iter().enumerate() {
        let Some(field) = current.get_field_by_name(segment) else {
            return Err(
                "ai_response_guard: a `grpc.methods` `text_fields` path names a field that \
                 is not in the descriptor"
                    .to_string(),
            );
        };
        if field.is_map() {
            return Err(
                "ai_response_guard: a `grpc.methods` `text_fields` path may not traverse a \
                 map field"
                    .to_string(),
            );
        }
        let last = index + 1 == path.len();
        match field.kind() {
            Kind::String if last => return Ok(()),
            Kind::Message(next) if !last => current = next,
            _ => {
                return Err(
                    "ai_response_guard: a `grpc.methods` `text_fields` path must end at a \
                     string field"
                        .to_string(),
                );
            }
        }
    }
    Err("ai_response_guard: a `grpc.methods` `text_fields` path must not be empty".to_string())
}

/// Validate the `grpc` block against an already-loaded descriptor pool.
pub(crate) fn validate_grpc_descriptor_config(
    config: &Value,
    pool: &DescriptorPool,
) -> Result<(), String> {
    match parse_grpc_shape(config)? {
        Some(shape) => resolve_grpc_shape(&shape, pool).map(|_| ()),
        None => Ok(()),
    }
}

/// Build the runtime gRPC inspection contract.
///
/// A readable-but-invalid descriptor rejects the candidate configuration, so
/// the last known-good plugin generation stays in place. A descriptor that is
/// simply not present on this node keeps the enrollment set — governed methods
/// then fail closed at request time — instead of silently un-enrolling them.
fn load_grpc_inspection(
    config: &Value,
    mode: DescriptorLoadMode,
) -> Result<Option<GrpcInspection>, String> {
    let Some(shape) = parse_grpc_shape(config)? else {
        return Ok(None);
    };
    let enrolled_methods: HashSet<String> = shape.methods.keys().cloned().collect();
    let unresolved = GrpcInspection {
        methods: HashMap::new(),
        enrolled_methods: enrolled_methods.clone(),
        max_message_bytes: shape.max_message_bytes,
        max_messages: shape.max_messages,
        dependency_unavailable: true,
    };

    if matches!(mode, DescriptorLoadMode::ShapeOnly) {
        return Ok(Some(unresolved));
    }

    let pool = match load_grpc_descriptor_pool_inner(&shape.descriptor_path) {
        Ok(pool) => pool,
        Err((true, _)) => {
            warn_sampled!(
                plugin = "ai_response_guard",
                "Protobuf descriptor dependency is unavailable; enrolled gRPC methods fail closed"
            );
            return Ok(Some(unresolved));
        }
        Err((false, message)) => return Err(message),
    };

    Ok(Some(GrpcInspection {
        methods: resolve_grpc_shape(&shape, &pool)?,
        enrolled_methods,
        max_message_bytes: shape.max_message_bytes,
        max_messages: shape.max_messages,
        dependency_unavailable: false,
    }))
}

#[async_trait]
impl Plugin for AiResponseGuard {
    fn name(&self) -> &str {
        "ai_response_guard"
    }

    fn is_authorize_plugin(&self) -> bool {
        false
    }

    fn priority(&self) -> u16 {
        super::priority::AI_RESPONSE_GUARD
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        crate::plugins::PluginHooks::AFTER_PROXY
    }

    fn supported_protocols(&self) -> &'static [super::ProxyProtocol] {
        // Native gRPC is in scope only through the explicit `grpc` enrollment
        // block. Without it the plugin stays HTTP-only rather than advertising
        // inert gRPC enforcement or forcing protobuf responses to buffer.
        if self.grpc.is_some() {
            super::HTTP_GRPC_PROTOCOLS
        } else {
            super::HTTP_ONLY_PROTOCOLS
        }
    }

    /// An instance that can refuse a response decides what its routes return,
    /// so a flavor view that omits it must refuse the request rather than serve
    /// it unguarded: the client picks the flavor with its `Content-Type` or
    /// upgrade headers, and a backend that ignores them answers with the JSON
    /// this instance governs. Native gRPC is only refused without a `grpc`
    /// block, which is what puts the instance on that view. A `warn`-only
    /// instance never refuses anything.
    fn gates_request_admission(&self) -> bool {
        self.has_enforcing_disposition()
    }

    fn requires_response_body_buffering(&self) -> bool {
        // The constructor refuses an instance without a validation rule.
        true
    }

    /// A `grpc`-enrolled instance joins the backend-path boundary so the proxy
    /// binds the backend-effective path for every request on its route. That
    /// bound path is this instance's authoritative enrollment witness, never
    /// outranked by `grpc_full_method`, so enrollment never depends on a
    /// companion `grpc_method_router` (see [`Self::grpc_method_path`]). The
    /// buffering vote is cast after the bind on every dispatcher.
    fn requires_backend_path_resolution(&self) -> bool {
        self.grpc.is_some()
    }

    /// An `action`-independent structural rule (`require_json` /
    /// `required_fields`) rejects an empty successful body, so a zero-byte
    /// synthetic success (a mock or function reply) must reach the body phase
    /// instead of skipping it. No-content semantics (HEAD, 1xx, 204, 205, 304)
    /// keep their empty answer, and native gRPC is outside the JSON rules.
    fn should_process_empty_synthetic_response_body(
        &self,
        ctx: &RequestContext,
        response_status: u16,
    ) -> bool {
        (self.require_json || !self.required_fields.is_empty())
            && !ctx.is_native_grpc_request()
            && (200..300).contains(&response_status)
            && !synthetic_response_omits_body(&ctx.method, response_status)
    }

    fn should_buffer_response_body(&self, ctx: &RequestContext) -> bool {
        if request_method_omits_response_body(&ctx.method) {
            return false;
        }
        // A native-gRPC response is buffered only for a method the operator
        // enrolled: an un-enrolled method has no decodable contract, so pinning
        // it to the buffered path would cost streaming for no enforcement.
        if ctx.is_native_grpc_request() {
            return self.grpc_inspection_applies(ctx);
        }
        // Client-controlled streaming intent is not response evidence. Buffer
        // conservatively until the pristine backend Content-Type is known.
        true
    }

    fn may_release_response_body_under_retries(&self, ctx: &RequestContext) -> bool {
        // An enrolled native-gRPC method is governed by framing and descriptor,
        // never by a backend-controlled response media-type label.
        self.should_buffer_response_body(ctx) && !ctx.is_native_grpc_request()
    }

    fn should_release_response_body_under_retries(
        &self,
        ctx: &RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
    ) -> bool {
        self.should_buffer_response_body(ctx)
            && !ctx.is_native_grpc_request()
            && (synthetic_response_omits_body(&ctx.method, response_status)
                || original_response_is_event_stream(ctx, response_headers))
    }

    fn should_release_response_body_before_content_type_rewrite(
        &self,
        ctx: &RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
    ) -> bool {
        self.should_buffer_response_body(ctx)
            && !ctx.is_native_grpc_request()
            && (synthetic_response_omits_body(&ctx.method, response_status)
                || original_response_is_event_stream(ctx, response_headers))
    }

    fn should_buffer_response_body_for_content_type(
        &self,
        ctx: &RequestContext,
        content_type: Option<&str>,
        response_status: u16,
        _response_headers: &HashMap<String, String>,
    ) -> bool {
        self.should_buffer_response_body(ctx)
            && !synthetic_response_omits_body(&ctx.method, response_status)
            && (ctx.is_native_grpc_request()
                || !content_type.is_some_and(is_text_event_stream_media_type))
    }

    async fn after_proxy(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        // A `grpc` block leaves the methods it does not enroll alone because
        // this instance has no descriptor for their protobuf messages. A
        // backend that answered in ordinary HTTP instead sent a document the
        // HTTP rules govern, on a dispatch that never buffers it, so it is
        // uninspectable. An enrolled method keeps its framing contract, and a
        // gRPC response is never affected.
        if (200..300).contains(&response_status)
            && !synthetic_response_omits_body(&ctx.method, response_status)
            && ctx.is_native_grpc_request()
            && ctx.origin_answered_grpc_request_without_grpc()
            && !self.grpc_inspection_applies(ctx)
        {
            return self.respond_to_uninspectable(
                ctx,
                "non_grpc_response_to_grpc_request",
                "a gRPC request was answered with a response that is not gRPC",
            );
        }
        if !ctx.is_native_grpc_request()
            && self.should_buffer_response_body(ctx)
            && !synthetic_response_omits_body(&ctx.method, response_status)
            && original_response_is_event_stream(ctx, response_headers)
        {
            // This plugin's buffered SSE parser cannot safely decide an
            // unbounded stream before any bytes are committed. Reject for every
            // enforcing/redacting policy; warn-only configurations retain their
            // documented pass-through posture and record the explicit skip.
            return self.respond_to_uninspectable(
                ctx,
                "streaming_response_requires_bounded_inspection",
                "event-stream responses cannot be fully inspected before delivery",
            );
        }
        PluginResult::Continue
    }

    async fn on_response_body(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &mut HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        let result = self.inspect_response_body(ctx, response_status, response_headers, body);
        self.record_inspection_witness(ctx, response_status, response_headers, body, &result);
        result
    }

    async fn transform_response_body_with_context(
        &self,
        ctx: &mut RequestContext,
        body: &[u8],
        content_type: Option<&str>,
        response_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        // Protobuf redaction needs the request's gRPC method to select the
        // message descriptor, which only the context carries.
        // Every replacement this plugin produces is built inside a
        // materialisation bounded by THIS response's retained ceiling — the same
        // size as the window the transform phase reserved before invoking it —
        // so an amplifying redaction is refused during construction rather than
        // after a larger buffer is resident (GHSA-pwcm-6rh8-f2gh).
        let ceiling = ctx.retained_response_body_ceiling();
        if self.grpc_transform_applies(ctx, content_type) {
            let replacement = self.redacted_grpc_body(ctx, response_headers, body, ceiling);
            if let Some(redacted) = replacement.as_deref() {
                // Same private exact-output witness as the HTTP paths, so the
                // final re-inspection does not re-detect this instance's own
                // placeholders in the bytes it just verified.
                self.record_verified_redaction(
                    ctx,
                    redacted,
                    Some(Self::grpc_redaction_label(response_headers)),
                );
            }
            return self.discharge_pending_redaction(ctx, replacement);
        }
        // A gRPC or gRPC-Web response body is length-prefixed protobuf framing
        // — or the base64 armoring of it — whatever the response `Content-Type`
        // claims. The JSON/SSE/text rewriter below cannot address that
        // representation, and its `scan_fields: all` branch would regex-rewrite
        // raw frame bytes whenever they happen to be valid UTF-8, changing a
        // payload's length without its 5-byte prefix and corrupting the wire.
        //
        // The request flavor alone cannot gate this: a gRPC-Web request is
        // `HttpFlavor::Plain`, so keying on `is_native_grpc_request()` would
        // leave every browser gRPC client — translated by `grpc_web` (which
        // re-frames at priority 260, before this transform) or passed through
        // to a gRPC-Web backend — exposed to the text redactor. Only the
        // descriptor contract above may rewrite these bytes; when it does not
        // apply, `on_response_body` has already failed closed under the same
        // predicate for anything it detected, so deliver them unchanged.
        if ctx.is_native_grpc_request() || response_is_grpc_framed(ctx, content_type, body) {
            return None;
        }
        let mut detected = Vec::new();
        let mut sse_refused = false;
        let replacement = self.redacted_response_body(
            body,
            content_type,
            ceiling,
            &mut detected,
            &mut sse_refused,
        );
        if let Some(redacted) = replacement.as_deref() {
            self.record_verified_redaction(ctx, redacted, content_type);
            if !detected.is_empty() {
                merge_metadata_list(ctx, "ai_response_guard_redacted", &detected.join(","));
            }
        } else if !sse_refused
            && content_type.is_some_and(is_text_event_stream_media_type)
            && body.len() <= self.max_scan_bytes
            && ctx.plugin_state().is_some_and(|state| {
                state
                    .ai_response_guard_pending_redactions
                    .contains_key(&self.instance_id)
            })
            && !self.sse_body_has_residual(body, ceiling)
        {
            // Structural-only SSE matches deliberately leave the exact event
            // bytes untouched. A clean residual scan discharges that promise
            // without pretending a replacement was installed.
            self.record_verified_redaction(ctx, body, content_type);
            if let Some(state) = ctx.plugin_state_opt_mut() {
                state
                    .ai_response_guard_pending_redactions
                    .remove(&self.instance_id);
            }
        }
        self.discharge_pending_redaction(ctx, replacement)
    }

    fn requires_replay_response_body_transform(&self, ctx: &RequestContext) -> bool {
        ctx.plugin_state().is_some_and(|state| {
            state
                .ai_response_guard_replay_redactions
                .contains(&self.instance_id)
        })
    }

    /// Claim an ORIGIN-ENCODED buffered response so the shared representation
    /// gate decodes it to plaintext — or fails it closed — before detection
    /// (`GHSA-4vqr-427g-5cg7`).
    ///
    /// Narrow on purpose. An identity-coded response is already what this plugin
    /// inspects, so it is left on its pre-existing path; native gRPC framing is
    /// declined because its contract is descriptor-based and its per-message
    /// coding is `grpc-encoding` rather than `Content-Encoding`; and gateway
    /// compression is not a reason to claim, because it now runs in the deferred
    /// transport-encoding stage, after every decision and rewrite here.
    ///
    /// Disposition-aware for the same reason the uninspectable-response answer
    /// is: a `warn`-only instance passes every finding through, so claiming on
    /// its behalf would turn an origin coding this gateway cannot decode into a
    /// `502` for a configuration that was never allowed to refuse anything.
    fn enforces_response_body_policy(
        &self,
        ctx: &RequestContext,
        response_content_type: Option<&str>,
        _response_body: &[u8],
    ) -> bool {
        self.has_enforcing_disposition()
            && !ctx.is_native_grpc_request()
            && !response_content_type
                .is_some_and(crate::plugins::utils::body_transform::is_framed_grpc_content_type)
            && ctx
                .metadata
                .contains_key(crate::proxy::ORIGIN_ENCODED_RESPONSE_METADATA_KEY)
    }

    /// Configuration- and request-only over-approximation, consulted before the
    /// response `Content-Type` is known.
    fn may_enforce_response_body_policy(&self, ctx: &RequestContext) -> bool {
        self.has_enforcing_disposition() && !ctx.is_native_grpc_request()
    }

    fn enforces_final_client_visible_response_body(&self, ctx: &RequestContext) -> bool {
        self.should_buffer_response_body(ctx)
    }

    /// The final verification seam for a promised redaction, plus the
    /// re-evaluation of the exact representation the client receives.
    ///
    /// Two failures are decided here, and both fail closed:
    ///
    /// 1. **An undischarged redaction.** A `redact` detection returns `Continue`
    ///    from inspection and relies on the producer phase to install the
    ///    replacement. Every way that can fail — a refused retained ceiling, a
    ///    refused scratch pass, a serialization error, a representation the
    ///    rewriter declines — surfaces as `None`, which the shared transform loop
    ///    reads as "unchanged". An outstanding promise here means the original
    ///    detected body is still in flight (`GHSA-pwcm-6rh8-f2gh`).
    /// 2. **Residual detected content after the semantic transforms.** Inspection
    ///    runs at phase 9, before `response_transformer` (priority 4000). A
    ///    configured rename can move backend-controlled content into a protected
    ///    field — `pending_choices` → `choices` — after the guard's only pass, and
    ///    add/update/remove rules can equally introduce blocked text, drop a
    ///    required field, or expand a completion past its length bound
    ///    (`GHSA-62jg-v563-4q23`). A private digest recognizes this instance's
    ///    residual-verified HTTP output. Only that exact output may reuse the
    ///    placeholder and structural-scalar exemptions; any changed bytes or
    ///    media type need a fresh detection pass.
    ///
    /// The re-run is a RESIDUAL scan, not a second redaction round: no transform
    /// remains to install a replacement, so a fresh `redact` detection becomes
    /// the same rejection as an undischarged promise. `warn` keeps passing
    /// through, so a monitoring deployment is not silently converted into a
    /// blocking one. Size, structure, and length rules still run on verified
    /// output, so placeholder expansion cannot bypass a completion limit.
    ///
    /// The gateway's own capacity terminal is not affected: when the transform
    /// phase installs it, the response is already replaced and this phase is not
    /// reached at all.
    async fn finalize_client_visible_response_body(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        // A final call cannot defer again: the representation gate must have
        // installed plaintext and retired the origin-encoding marker first.
        if !body.is_empty()
            && self.enforces_response_body_policy(
                ctx,
                response_headers.get("content-type").map(String::as_str),
                body,
            )
        {
            return self.respond_to_uninspectable(
                ctx,
                "encoded_response_not_decoded",
                "response content encoding was not decoded before final inspection",
            );
        }
        if let Some(detected) = ctx.plugin_state_opt_mut().and_then(|state| {
            state
                .ai_response_guard_pending_redactions
                .remove(&self.instance_id)
        }) {
            warn_sampled!(
                "ai_response_guard: detected content was not redacted before delivery (types: {}), rejecting response",
                detected
            );
            return self.undelivered_redaction_reject(ctx, detected);
        }

        // The exact representation phase 9 already inspected and found nothing
        // to act on (same bytes, status, media type, and gRPC message
        // encoding): a second parse and scan would reach the same verdict. Any
        // later change — a `response_transformer` rename moving content into a
        // governed field, a relabeled media type, a new status — misses the
        // witness and gets the full fresh pass (`GHSA-62jg-v563-4q23`).
        if self.has_inspection_witness(ctx, response_status, response_headers, body) {
            return PluginResult::Continue;
        }

        // Re-inspect the published representation.
        let result = self.inspect_response_body(ctx, response_status, response_headers, body);
        if !matches!(result, PluginResult::Continue) {
            return result;
        }
        // A `redact` disposition registers a promise instead of rejecting. There
        // is no producer left to discharge it, so an outstanding promise here is
        // residual detected content in the delivered bytes.
        let Some(detected) = ctx.plugin_state_opt_mut().and_then(|state| {
            state
                .ai_response_guard_pending_redactions
                .remove(&self.instance_id)
        }) else {
            return PluginResult::Continue;
        };
        warn_sampled!(
            "ai_response_guard: detected content is still present in the final client-visible response (types: {}), rejecting response",
            detected
        );
        self.undelivered_redaction_reject(ctx, detected)
    }

    fn on_response_body_transformed(
        &self,
        _ctx: &mut RequestContext,
        response_headers: &mut HashMap<String, String>,
    ) {
        // These values describe the upstream representation and become stale
        // whenever redaction changes the client-visible bytes. The proxy calls
        // this hook only after a transform returns `Some`, so clean bodies keep
        // their validators.
        response_headers.retain(|key, _| {
            !RESPONSE_VALIDATORS
                .iter()
                .any(|header| key.eq_ignore_ascii_case(header))
        });
    }
}

impl AiResponseGuard {
    /// Phase-9 inspection of one buffered response representation. Also the
    /// final client-visible re-decision (`finalize_client_visible_response_body`)
    /// when the representation changed after this phase inspected it.
    fn inspect_response_body(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        // An absent body on a no-content response is HTTP's answer, not a
        // representation to inspect; bytes that somehow arrive on one are still
        // inspected.
        if body.is_empty() && synthetic_response_omits_body(&ctx.method, response_status) {
            return PluginResult::Continue;
        }

        // Native gRPC framing has its own descriptor-based contract; the
        // JSON/SSE/text document model below never applies to it.
        if ctx.is_native_grpc_request() {
            return self.inspect_grpc_response(ctx, response_status, response_headers, body);
        }

        // The shared representation gate owns origin decoding and its retained
        // budget. It runs before transforms, after this early inspection hook.
        // Defer only a response this instance claims there; the final hook must
        // inspect the installed plaintext even when no redaction was needed.
        if !body.is_empty()
            && self.enforces_response_body_policy(
                ctx,
                response_headers.get("content-type").map(String::as_str),
                body,
            )
        {
            return PluginResult::Continue;
        }

        // Enforce the aggregate scan/work bound before the successful-response
        // content gate. Buffered non-2xx error bodies still reach the transform
        // phase, so returning before this check would let a large raw body evade
        // the configured fail-closed/warn disposition and reach a redaction
        // regex pass outside the bound.
        if body.len() > self.max_scan_bytes {
            debug!(
                body_size = body.len(),
                max_scan_bytes = self.max_scan_bytes,
                "ai_response_guard: rejecting or warning on oversized governed response"
            );
            return self.respond_to_uninspectable(
                ctx,
                "body_exceeds_max_scan_bytes",
                "response body exceeds max_scan_bytes",
            );
        }

        // Content governance remains scoped to successful responses. The size
        // policy above is representation-independent and applies to every
        // buffered status.
        if !(200..300).contains(&response_status) {
            return PluginResult::Continue;
        }

        let content_type = response_headers
            .get("content-type")
            .map(|s| s.as_str())
            .unwrap_or("");

        let is_sse = is_text_event_stream_media_type(content_type);
        let is_json = is_json_content_type(content_type);

        if body.is_empty() {
            if self.require_json || !self.required_fields.is_empty() {
                return self.respond_to_uninspectable(
                    ctx,
                    "empty_response_body",
                    "response body is empty",
                );
            }
            return PluginResult::Continue;
        }

        // A gRPC-framed response reaching the JSON/SSE/text model belongs to a
        // request that is not native gRPC (a native one returned above), so the
        // descriptor contract cannot name a message type for it and
        // `transform_response_body` declines these bytes. Scanning length-
        // prefixed frames as a raw text document would let `scan_mode: all`
        // report a redaction the transform can never apply; fail closed for
        // enforcing actions instead, exactly as content mode already does.
        //
        // gRPC-Web is the same grammar and the same hazard, and it is what a
        // browser client on a mixed route actually sends: its request flavor is
        // `Plain`, so it never reaches `inspect_grpc_response` above, and
        // `grpc_web`'s `after_proxy` has already relabeled the response to
        // `application/grpc-web*` — a native-gRPC media-type test alone would
        // let those frames through to the text redactor.
        if response_is_grpc_framed(ctx, Some(content_type), body) {
            return self.respond_to_uninspectable(
                ctx,
                "grpc_framed_response_requires_grpc_contract",
                "gRPC-framed responses are only inspectable through the grpc enrollment contract",
            );
        }

        // --- SSE path: parse frames, extract accumulated texts, detect ---
        if is_sse {
            if self.require_json || !self.required_fields.is_empty() {
                return self.respond_to_uninspectable(
                    ctx,
                    "sse_cannot_satisfy_json_structure",
                    "SSE is not a single JSON response",
                );
            }
            let parsed = parse_sse_data_frames_checked(body);
            if !parsed.fully_parsed {
                return self.respond_to_uninspectable(
                    ctx,
                    "uninspectable_sse",
                    "SSE contains malformed, non-JSON, or non-UTF-8 data",
                );
            }
            let (frames, events) = (parsed.frames, parsed.events);
            if frames.is_empty() && self.scan_mode != ScanMode::All {
                return PluginResult::Continue;
            }
            // Same duplicate-member ambiguity as the JSON path, per `data:`
            // payload and per serialized tool-argument document in a frame;
            // arguments reassembled ACROSS frames are screened by the
            // reassembly below and report as not fully reassembled.
            if self.decides_on_collapsed_json()
                && (std::str::from_utf8(body).is_ok_and(sse_data_payloads_are_ambiguous)
                    || frames.iter().any(argument_documents_are_ambiguous))
            {
                let result = self.respond_to_uninspectable(
                    ctx,
                    "ambiguous_json_document",
                    "SSE data contains duplicate JSON object members",
                );
                if !matches!(result, PluginResult::Continue) {
                    return result;
                }
            }

            let StreamTexts {
                texts: accumulated,
                completion_texts,
                fully_reassembled,
            } = self.extract_sse_completion_texts_checked(&frames, &events);
            if !fully_reassembled {
                // A provider stream carried something reassembly could not
                // cover — an Anthropic event, delta type, or content-block
                // index, or a malformed / unfoldable Gemini `candidates` frame
                // — so the accumulated text is not proof the whole response is
                // clean.
                return self.respond_to_uninspectable(
                    ctx,
                    "uninspectable_sse",
                    "SSE contains an unsupported provider streaming event",
                );
            }

            // The JSON path's rule for a completion whose text is in a shape
            // this guard does not know.
            if accumulated.is_empty()
                && self.scan_mode == ScanMode::Content
                && self.reads_completion_texts()
                && frames.iter().any(carries_unread_text)
            {
                let result = self.respond_to_uninspectable(
                    ctx,
                    "unrecognized_completion_shape",
                    "SSE completion holds text in a shape this guard cannot read",
                );
                if !matches!(result, PluginResult::Continue) {
                    return result;
                }
            }

            // Check max completion length on accumulated text
            if self.max_completion_length > 0 {
                let completion = accumulated.get(..completion_texts).unwrap_or(&accumulated);
                if let Some(reason) = self.check_completion_length(completion) {
                    match self.action {
                        GuardAction::Reject | GuardAction::Redact => {
                            Self::mark_rejected(ctx, reason.clone());
                            return PluginResult::Reject {
                                status_code: 502,
                                body: format!(
                                    r#"{{"error":"AI response guard: {}"}}"#,
                                    escape_json_string(&reason)
                                ),
                                headers: HashMap::new(),
                            };
                        }
                        GuardAction::Warn => {
                            merge_metadata_list(ctx, "ai_response_guard_warning", &reason);
                        }
                    }
                }
            }

            if self.has_verified_redaction(ctx, body, Some(content_type)) {
                return PluginResult::Continue;
            }
            let detected = if self.scan_mode == ScanMode::All {
                self.detect_matches_in_decoded_sse_frames(
                    &frames,
                    &events,
                    std::str::from_utf8(body).ok(),
                )
            } else {
                let refs: Vec<&str> = accumulated.iter().map(|s| s.as_str()).collect();
                self.detect_matches(&refs)
            };

            if detected.is_empty() {
                return PluginResult::Continue;
            }

            let retained_ceiling = ctx.retained_response_body_ceiling();
            if self.action == GuardAction::Redact {
                match self.redact_sse_leaves_residual(body, retained_ceiling) {
                    None => {
                        // Aggregate retained-memory exhaustion — not restricted
                        // content. Mark the one-shot pending signal so the
                        // enclosing on_response_body loop installs the shared
                        // capacity terminal.
                        ctx.mark_buffered_response_capacity_refusal_pending();
                        return PluginResult::Continue;
                    }
                    Some(true) => {
                        debug!(
                            "ai_response_guard: redact leaves residual SSE content, rejecting response"
                        );
                        let types_json: Vec<String> = detected
                            .iter()
                            .map(|t| format!("\"{}\"", escape_json_string(t)))
                            .collect();
                        Self::mark_rejected(ctx, detected.join(","));
                        return PluginResult::Reject {
                            status_code: 502,
                            body: format!(
                                r#"{{"error":"AI response blocked by content guard","detected_types":[{}],"message":"Response contains restricted content that could not be redacted before delivery."}}"#,
                                types_json.join(","),
                            ),
                            headers: HashMap::new(),
                        };
                    }
                    Some(false) => {}
                }
            }

            return self.respond_to_detection(ctx, response_status, &detected);
        }

        // --- JSON record stream (Ollama NDJSON, Cohere v1 stream+json) ---
        //
        // A structural rule needs ONE document, which a record stream is not:
        // it takes the JSON path below and is refused there.
        if is_json_records_media_type(content_type)
            && !self.require_json
            && self.required_fields.is_empty()
        {
            return self.inspect_json_records(ctx, response_status, content_type, body);
        }

        // Scan-all can safely inspect arbitrary UTF-8 representations as raw
        // text. Structured content mode has no completion mapping for them, so
        // enforcing actions fail closed instead of silently passing through.
        if !is_json && !self.require_json && self.required_fields.is_empty() {
            if self.scan_mode == ScanMode::All {
                let Ok(text) = std::str::from_utf8(body) else {
                    return self.respond_to_uninspectable(
                        ctx,
                        "non_utf8_response",
                        "response body is not valid UTF-8",
                    );
                };
                if let Some(reason) = self.check_completion_length(&[text]) {
                    match self.action {
                        GuardAction::Reject | GuardAction::Redact => {
                            Self::mark_rejected(ctx, reason.clone());
                            return PluginResult::Reject {
                                status_code: 502,
                                body: format!(
                                    r#"{{"error":"AI response guard: {}"}}"#,
                                    escape_json_string(&reason)
                                ),
                                headers: HashMap::new(),
                            };
                        }
                        GuardAction::Warn => {
                            merge_metadata_list(ctx, "ai_response_guard_warning", &reason);
                        }
                    }
                }
                if self.has_verified_redaction(ctx, body, Some(content_type)) {
                    return PluginResult::Continue;
                }
                let detected = self.detect_matches(&[text]);
                return if detected.is_empty() {
                    PluginResult::Continue
                } else {
                    self.respond_to_detection(ctx, response_status, &detected)
                };
            }
            return self.respond_to_uninspectable(
                ctx,
                "unsupported_response_content_type",
                "response content type is not inspectable in content mode",
            );
        }

        // --- JSON path ---

        // Parse JSON
        let json: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => {
                return self.respond_to_uninspectable(
                    ctx,
                    "invalid_json",
                    "response body is not valid JSON",
                );
            }
        };

        // Every content rule below decides on serde's collapsed tree, which
        // keeps only the LAST of duplicate object members, while the original
        // bytes — first member included — are what the client receives and its
        // parser may keep the first. An overwritten member carrying `\u0040`-
        // escaped PII is invisible to both the decoded passes (dropped) and the
        // raw pass (still escaped), so an ambiguous document is not inspectable
        // evidence. The same holds for a serialized tool `arguments` document.
        if self.decides_on_collapsed_json()
            && (ctx.json_scan_memo.ambiguity(body).is_some()
                || argument_documents_are_ambiguous(&json))
        {
            let result = self.respond_to_uninspectable(
                ctx,
                "ambiguous_json_document",
                "response JSON contains duplicate object members",
            );
            if !matches!(result, PluginResult::Continue) {
                return result;
            }
        }

        // Check required fields
        for field in &self.required_fields {
            if json.get(field.as_str()).is_none() {
                Self::mark_rejected(ctx, format!("missing_required_field:{field}"));
                return PluginResult::Reject {
                    status_code: 502,
                    body: format!(
                        r#"{{"error":"AI response missing required field: \"{}\""}}"#,
                        escape_json_string(field)
                    ),
                    headers: HashMap::new(),
                };
            }
        }

        // Pattern detection in scan-all is handled separately below, but the
        // completion-length rule is independent of scan mode and must still
        // inspect supported completion/tool fields.
        let mut texts = Vec::new();
        // The texts beside the completion: scanned, but not limited in length.
        let mut side_texts = Vec::new();
        let mut covered = true;
        match stream_frame_array(&json) {
            Some(frames) => {
                let read = self.extract_record_texts(frames, &mut texts);
                covered = read.fully_reassembled;
                side_texts = texts.split_off(read.side_start.min(texts.len()));
            }
            None if self.scan_mode == ScanMode::Content || self.max_completion_length > 0 => {
                collect_document_texts(&json, &mut texts);
                collect_side_texts(&json, &mut side_texts);
            }
            None => {}
        }
        // The array form of a stream is held to the rule the SSE form is: a
        // frame the reassembly could not fold is not evidence of a clean
        // response.
        if !covered {
            let result = self.respond_to_uninspectable(
                ctx,
                "uninspectable_stream",
                "response stream contains a frame this guard cannot read",
            );
            if !matches!(result, PluginResult::Continue) {
                return result;
            }
        }
        // A completion none of whose fields could be read, although it holds
        // text, is a shape this guard does not know rather than a clean one.
        if self.scan_mode == ScanMode::Content
            && texts.is_empty()
            && side_texts.is_empty()
            && self.reads_completion_texts()
            && carries_unread_text(&json)
        {
            let result = self.respond_to_uninspectable(
                ctx,
                "unrecognized_completion_shape",
                "response completion holds text in a shape this guard cannot read",
            );
            if !matches!(result, PluginResult::Continue) {
                return result;
            }
        }

        // Check max completion length
        if !texts.is_empty()
            && let Some(reason) = self.check_completion_length(&texts)
        {
            match self.action {
                GuardAction::Reject | GuardAction::Redact => {
                    Self::mark_rejected(ctx, reason.clone());
                    return PluginResult::Reject {
                        status_code: 502,
                        body: format!(
                            r#"{{"error":"AI response guard: {}"}}"#,
                            escape_json_string(&reason)
                        ),
                        headers: HashMap::new(),
                    };
                }
                GuardAction::Warn => {
                    merge_metadata_list(ctx, "ai_response_guard_warning", &reason);
                }
            }
        }

        // Detect PII and blocked content
        if self.has_verified_redaction(ctx, body, Some(content_type)) {
            return PluginResult::Continue;
        }
        let detected = if self.scan_mode == ScanMode::All {
            self.detect_matches_in_decoded_json(&json, std::str::from_utf8(body).ok())
        } else {
            texts.append(&mut side_texts);
            self.detect_matches(&texts)
        };

        if detected.is_empty() {
            return PluginResult::Continue;
        }

        // Redact mode can detect PII the redactor cannot rewrite — in scan-all,
        // object keys, numeric scalars, cross-token custom patterns, and
        // duplicate-key values; in content mode, matches that exist only across
        // adjacent content-array parts and decoded tool-argument keys/numbers.
        // Forwarding such a body while reporting it `redacted` would leak PII,
        // so fail closed (reject) when redaction would leave residual
        // detections rather than emit false "redacted" telemetry. Bodies whose
        // PII is fully rewritable fall through to the normal redact path below.
        //
        // Both residual scans build a COMPLETE redacted candidate (a cloned
        // document tree, and in scan-all its serialized form) during INSPECTION,
        // where no producer phase has reserved anything. That candidate is
        // upstream-shaped and the same order of size as the response, so it is
        // charged like any other retained allocation: a window sized to this
        // response's retained ceiling is reserved before the candidate exists
        // and released as soon as the scan is done, keeping the peak at the
        // documented two ceilings. A budget that cannot admit the window is a
        // capacity refusal — not residual restricted content — and must select
        // the shared health-neutral terminal (GHSA-pwcm-6rh8-f2gh).
        if self.action == GuardAction::Redact {
            match crate::proxy::response_buffer_budget::ResponseTransformWindow::open(
                ctx.retained_response_body_ceiling(),
            ) {
                None => {
                    ctx.mark_buffered_response_capacity_refusal_pending();
                    return PluginResult::Continue;
                }
                Some(window) => {
                    let leaves_residual = if self.scan_mode == ScanMode::All {
                        self.redact_leaves_residual(&json, body.len(), window.window_bytes())
                    } else {
                        self.content_redact_leaves_residual(
                            &json,
                            body.len(),
                            window.window_bytes(),
                        )
                    };
                    drop(window);
                    if leaves_residual {
                        debug!(
                            "ai_response_guard: redact leaves residual content, rejecting response"
                        );
                        let types_json: Vec<String> = detected
                            .iter()
                            .map(|t| format!("\"{}\"", escape_json_string(t)))
                            .collect();
                        Self::mark_rejected(ctx, detected.join(","));
                        return PluginResult::Reject {
                            status_code: 502,
                            body: format!(
                                r#"{{"error":"AI response blocked by content guard","detected_types":[{}],"message":"Response contains restricted content that could not be redacted before delivery."}}"#,
                                types_json.join(","),
                            ),
                            headers: HashMap::new(),
                        };
                    }
                }
            }
        }

        self.respond_to_detection(ctx, response_status, &detected)
    }

    /// Inspect a response that is a sequence of JSON documents (Ollama
    /// `application/x-ndjson`, Cohere v1 `application/stream+json`).
    ///
    /// Each record is read as a document of its own and the fragments are
    /// assembled across records, because a client renders the concatenation: a
    /// value the model emitted in two records is whole in neither. Content mode
    /// has no in-place rewrite for a value it finds this way, so `redact`
    /// refuses the response. Scan-all keeps its raw text redaction for a match
    /// that lies inside one record and refuses the rest.
    fn inspect_json_records(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        content_type: &str,
        body: &[u8],
    ) -> PluginResult {
        let parsed = parse_json_records(body, true).unwrap_or_default();
        if !parsed.complete {
            return self.respond_to_uninspectable(
                ctx,
                "invalid_json",
                "response body is not a readable sequence of JSON records",
            );
        }
        let records = parsed.records;
        if parsed.ambiguous || records.iter().any(argument_documents_are_ambiguous) {
            let result = self.respond_to_uninspectable(
                ctx,
                "ambiguous_json_document",
                "response JSON contains duplicate object members",
            );
            if !matches!(result, PluginResult::Continue) {
                return result;
            }
        }

        let mut texts: Vec<Cow<'_, str>> = Vec::new();
        let read = self.extract_record_texts(&records, &mut texts);
        // Content mode has no mapping for a stream none of whose records is a
        // completion it knows; scan-all still reads every string of it.
        let unmapped = texts.is_empty() && self.scan_mode == ScanMode::Content;
        if !read.fully_reassembled || unmapped {
            let result = self.respond_to_uninspectable(
                ctx,
                if unmapped {
                    "unsupported_response_content_type"
                } else {
                    "uninspectable_stream"
                },
                "response stream contains a record this guard cannot read",
            );
            if !matches!(result, PluginResult::Continue) {
                return result;
            }
        }

        // Every record parsed, so the body is UTF-8.
        let raw = std::str::from_utf8(body).unwrap_or_default();
        let over_length = if texts.is_empty() {
            self.check_completion_length(&[raw])
        } else {
            self.check_completion_length(texts.get(..read.side_start).unwrap_or(&texts))
        };
        if let Some(reason) = over_length {
            if self.action != GuardAction::Warn {
                Self::mark_rejected(ctx, reason.clone());
                return PluginResult::Reject {
                    status_code: 502,
                    body: format!(
                        r#"{{"error":"AI response guard: {}"}}"#,
                        escape_json_string(&reason)
                    ),
                    headers: HashMap::new(),
                };
            }
            merge_metadata_list(ctx, "ai_response_guard_warning", &reason);
        }

        if self.has_verified_redaction(ctx, body, Some(content_type)) {
            return PluginResult::Continue;
        }
        if self.scan_mode == ScanMode::All {
            for record in &records {
                collect_decoded_json_strings_outside_structural(record, &mut texts);
                collect_decoded_argument_tokens(record, &mut texts);
            }
            texts.push(Cow::Borrowed(raw));
        }
        let detected = self.detect_matches(&texts);
        if detected.is_empty() {
            return PluginResult::Continue;
        }
        drop(texts);
        drop(records);

        if self.action == GuardAction::Redact {
            match self.record_redaction_leaves_residual(body, ctx.retained_response_body_ceiling())
            {
                None => {
                    ctx.mark_buffered_response_capacity_refusal_pending();
                    return PluginResult::Continue;
                }
                Some(true) => {
                    debug!(
                        "ai_response_guard: detected content in a JSON record stream cannot be redacted, rejecting response"
                    );
                    return self.undelivered_redaction_reject(ctx, detected.join(","));
                }
                Some(false) => {}
            }
        }
        self.respond_to_detection(ctx, response_status, &detected)
    }

    /// Whether the text redaction the transform phase applies to a JSON record
    /// stream would leave a match behind. `None` is a retained-memory refusal.
    ///
    /// Only scan-all rewrites such a body, as raw text. The rewritten records
    /// are read again, decoded and assembled, because a JSON escape or a record
    /// boundary inside the value hides it from the raw rewrite.
    fn record_redaction_leaves_residual(&self, body: &[u8], ceiling: usize) -> Option<bool> {
        if self.scan_mode != ScanMode::All {
            return Some(true);
        }
        let window = crate::proxy::response_buffer_budget::ResponseTransformWindow::open(ceiling)?;
        let ceiling = window.window_bytes();
        let Some(redacted) = std::str::from_utf8(body)
            .ok()
            .and_then(|text| self.redact_text_bounded(text, ceiling))
        else {
            return Some(true);
        };
        let Some(parsed) = parse_json_records(&redacted, true).filter(|parsed| parsed.complete)
        else {
            return Some(true);
        };
        let mut texts: Vec<Cow<'_, str>> = Vec::new();
        self.extract_record_texts(&parsed.records, &mut texts);
        for record in &parsed.records {
            collect_decoded_json_strings_outside_structural(record, &mut texts);
            collect_decoded_argument_tokens(record, &mut texts);
        }
        // The rewritten body, its parsed records (the same order of size), and
        // the joined copies are resident beside the strip scratch.
        let resident = redacted
            .capacity()
            .saturating_mul(2)
            .saturating_add(owned_text_capacity(texts.iter()));
        let room = ceiling.saturating_sub(resident);
        Some(texts.iter().any(|text| {
            !matches!(
                self.text_residual_bounded(text.as_ref().as_bytes(), room),
                Some(false)
            )
        }))
    }

    /// Bind residual verification to this instance's exact output and media
    /// type. Keep the digest private to the request; public redaction metadata
    /// cannot authorize placeholder or structural-value exemptions.
    fn redaction_digest(body: &[u8], content_type: Option<&str>) -> [u8; 32] {
        let content_type = content_type.unwrap_or("");
        let mut digest = Sha256::new();
        digest.update((content_type.len() as u64).to_be_bytes());
        digest.update(content_type.as_bytes());
        digest.update(body);
        digest.finalize()
    }

    /// Private digest of one inspected representation: status, media type,
    /// gRPC message encoding, and exact bytes.
    fn inspection_digest(
        response_status: u16,
        response_headers: &HashMap<String, String>,
        body: &[u8],
    ) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(response_status.to_be_bytes());
        for name in ["content-type", "grpc-encoding"] {
            match response_headers.get(name) {
                Some(value) => {
                    digest.update([1u8]);
                    digest.update((value.len() as u64).to_be_bytes());
                    digest.update(value.as_bytes());
                }
                None => digest.update([0u8]),
            }
        }
        digest.update(body);
        digest.finalize()
    }

    /// Record (or retire) this instance's witness that phase 9 inspected these
    /// exact bytes and left nothing for a later phase to do.
    ///
    /// Only a `Continue` that is a complete decision counts: not a deferral to
    /// the shared representation gate (the plaintext has not been inspected
    /// yet), and not a `redact` promise still waiting for its transform. The
    /// witness is per instance and private to the request, like the
    /// verified-redaction digest, so neither metadata nor another instance can
    /// mint it.
    fn record_inspection_witness(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
        body: &[u8],
        result: &PluginResult,
    ) {
        let deferred = !body.is_empty()
            && self.enforces_response_body_policy(
                ctx,
                response_headers.get("content-type").map(String::as_str),
                body,
            );
        let redaction_pending = ctx.plugin_state().is_some_and(|state| {
            state
                .ai_response_guard_pending_redactions
                .contains_key(&self.instance_id)
        });
        if !matches!(result, PluginResult::Continue) || deferred || redaction_pending {
            if let Some(state) = ctx.plugin_state_opt_mut() {
                state
                    .ai_response_guard_inspected_clean
                    .remove(&self.instance_id);
            }
            return;
        }
        let digest = Self::inspection_digest(response_status, response_headers, body);
        ctx.plugin_state_mut()
            .ai_response_guard_inspected_clean
            .insert(self.instance_id, digest);
    }

    fn has_inspection_witness(
        &self,
        ctx: &RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
        body: &[u8],
    ) -> bool {
        ctx.plugin_state()
            .and_then(|state| {
                state
                    .ai_response_guard_inspected_clean
                    .get(&self.instance_id)
            })
            .is_some_and(|digest| {
                *digest == Self::inspection_digest(response_status, response_headers, body)
            })
    }

    fn record_verified_redaction(
        &self,
        ctx: &mut RequestContext,
        body: &[u8],
        content_type: Option<&str>,
    ) {
        ctx.plugin_state_mut()
            .ai_response_guard_verified_redactions
            .insert(self.instance_id, Self::redaction_digest(body, content_type));
    }

    fn has_verified_redaction(
        &self,
        ctx: &RequestContext,
        body: &[u8],
        content_type: Option<&str>,
    ) -> bool {
        ctx.plugin_state()
            .and_then(|state| {
                state
                    .ai_response_guard_verified_redactions
                    .get(&self.instance_id)
            })
            .is_some_and(|digest| *digest == Self::redaction_digest(body, content_type))
    }

    /// The shared terminal for detected content that is still in the bytes the
    /// client would receive — whether the promised redaction never ran or a later
    /// semantic transform reintroduced it.
    fn undelivered_redaction_reject(
        &self,
        ctx: &mut RequestContext,
        detected: String,
    ) -> PluginResult {
        Self::mark_rejected(ctx, detected.clone());
        let types_json: Vec<String> = detected
            .split(',')
            .filter(|name| !name.is_empty())
            .map(|name| format!("\"{}\"", escape_json_string(name)))
            .collect();
        PluginResult::Reject {
            status_code: 502,
            body: format!(
                r#"{{"error":"AI response blocked by content guard","detected_types":[{}],"message":"Response contains restricted content that could not be redacted before delivery."}}"#,
                types_json.join(","),
            ),
            headers: HashMap::new(),
        }
    }

    /// Clear this instance's promised-redaction marker when — and only when — a
    /// replacement was actually produced.
    ///
    /// `None` leaves the marker outstanding, so
    /// `finalize_client_visible_response_body` turns it into a rejection instead of letting the original detected body be
    /// forwarded as "unchanged".
    fn discharge_pending_redaction(
        &self,
        ctx: &mut RequestContext,
        replacement: Option<Vec<u8>>,
    ) -> Option<Vec<u8>> {
        if replacement.is_some()
            && let Some(state) = ctx.plugin_state_opt_mut()
        {
            state
                .ai_response_guard_pending_redactions
                .remove(&self.instance_id);
        }
        replacement
    }

    /// The single ceiling-bounded materialisation point for this plugin's
    /// JSON / SSE / text replacement bodies.
    fn redacted_response_body(
        &self,
        body: &[u8],
        content_type: Option<&str>,
        ceiling: usize,
        detected: &mut Vec<String>,
        sse_refused: &mut bool,
    ) -> Option<Vec<u8>> {
        if !self.needs_body_transform {
            return None;
        }

        // Native gRPC and gRPC-Web bodies are only ever rewritten through the
        // context-carrying entry point above, which knows the method contract.
        if content_type.is_some_and(is_framed_grpc_content_type) {
            return None;
        }

        // This check intentionally precedes content-type dispatch and UTF-8
        // conversion. Raw non-JSON bodies (including non-2xx error text skipped
        // by content inspection) must never enter regex redaction above the
        // configured aggregate scan/work limit.
        if body.len() > self.max_scan_bytes {
            return None;
        }

        if let Some(ct) = content_type {
            if is_text_event_stream_media_type(ct) {
                let redacted = match self.rewrite_sse_body(body, ceiling) {
                    SseRewrite::Rewritten(output) => output,
                    SseRewrite::Unchanged => return None,
                    SseRewrite::Refused => {
                        *sse_refused = true;
                        return None;
                    }
                };
                return (!self.sse_body_has_residual(&redacted, ceiling)).then_some(redacted);
            }
            if !is_json_content_type(ct) {
                if self.scan_mode != ScanMode::All {
                    return None;
                }
                let text = std::str::from_utf8(body).ok()?;
                *detected = self.detect_matches(&[text]);
                let redacted = self.redact_text_bounded(text, ceiling)?;
                if redacted == text.as_bytes() {
                    return None;
                }
                if self.text_has_residual(&redacted, ceiling.checked_sub(redacted.capacity())?)? {
                    return None;
                }
                return Some(redacted);
            }
        }

        let mut json: Value = match serde_json::from_slice(body) {
            Ok(json) => json,
            Err(_) if self.scan_mode == ScanMode::All => {
                let text = std::str::from_utf8(body).ok()?;
                *detected = self.detect_matches(&[text]);
                let redacted = self.redact_text_bounded(text, ceiling)?;
                if redacted == text.as_bytes() {
                    return None;
                }
                if self.text_has_residual(&redacted, ceiling.checked_sub(redacted.capacity())?)? {
                    return None;
                }
                return Some(redacted);
            }
            Err(_) => return None,
        };

        // Representation-safe on its own, like the residual checks below: a
        // duplicate-member document cannot be rewritten into the bytes a
        // first-member parser reads. `on_response_body` refuses it first.
        if crate::util::json_dup_keys::slice_ambiguity(body).is_some()
            || argument_documents_are_ambiguous(&json)
        {
            return None;
        }
        let budget = RedactionBudget::for_response(body.len(), ceiling);
        if self.scan_mode == ScanMode::All {
            *detected = self.detect_matches_in_decoded_json(&json, std::str::from_utf8(body).ok());
            if detected.is_empty() {
                return None;
            }
            // `on_response_body` rejects this case in the normal pipeline.
            // Keep the transform independently representation-safe as well:
            // never mutate decoded keys, numbers, duplicate members, or other
            // matches the value-only redactor cannot rewrite.
            if self.redact_leaves_residual(&json, body.len(), ceiling) {
                return None;
            }
            self.redact_all_document_strings(&mut json, &budget);
        } else {
            let texts = self.extract_completion_texts(&json);
            *detected = self.detect_matches(&texts);
            if detected.is_empty() {
                return None;
            }
            if self.content_redact_leaves_residual(&json, body.len(), ceiling) {
                return None;
            }
            self.redact_response_json(&mut json, &budget);
        }
        if budget.is_exhausted() {
            return None;
        }

        // The working tree is still live while its serialization is built, so
        // the serializer gets only the room the tree (body + charged growth,
        // in serialized units) leaves in the one window (#6657).
        let tree_live = body.len().saturating_add(budget.charged_growth());
        crate::proxy::response_buffer_budget::bounded_json_vec(
            &json,
            ceiling.saturating_sub(tree_live),
        )
    }
}

/// Merge the comma-separated `values` into the comma-separated list at `key`,
/// keeping first-seen order and dropping repeats.
///
/// Several `ai_response_guard` instances can govern one response (for example
/// one redacting emails and one warning on SSNs), and the final client-visible
/// phase re-runs inspection; a plain insert let the later write erase the
/// earlier instance's findings from transaction logs and
/// `ai_transcript_audit` records. A union keeps every finding under the same
/// public keys.
fn merge_metadata_list(ctx: &mut RequestContext, key: &str, values: &str) {
    if !ctx.metadata.contains_key(key) {
        ctx.metadata.insert(key.to_string(), values.to_string());
        return;
    }
    let Some(existing) = ctx.metadata.get_mut(key) else {
        return;
    };
    for value in values.split(',').filter(|value| !value.is_empty()) {
        if existing.split(',').any(|present| present == value) {
            continue;
        }
        if !existing.is_empty() {
            existing.push(',');
        }
        existing.push_str(value);
    }
}

/// One `replace_all` pass with a LITERAL replacement, written through `sink`.
///
/// Equivalent to `regex.replace_all(text, NoExpand(placeholder))`: `replace_all`
/// iterates the same non-overlapping match sequence `find_iter` yields, and a
/// `NoExpand` replacement is emitted verbatim with no capture-group expansion.
/// The difference is only that the result is written incrementally instead of
/// being returned as a complete `String` (GHSA-pwcm-6rh8-f2gh).
fn write_pattern_replaced(
    sink: &mut crate::proxy::response_buffer_budget::BoundedResponseBodySink,
    regex: &Regex,
    placeholder: &str,
    text: &str,
    admit: impl Fn(&str) -> bool,
) -> bool {
    let bytes = text.as_bytes();
    let mut last = 0;
    for matched in regex.find_iter(text) {
        // A zero-width match would re-emit the placeholder at every position;
        // admission refuses empty-matching patterns, and a contextual
        // assertion that still yields an empty span is refused here.
        if matched.start() == matched.end() {
            return false;
        }
        // A match that is not a finding (failed validator, allowlisted value)
        // stays in the output verbatim.
        if !admit(matched.as_str()) {
            continue;
        }
        if !sink.push(&bytes[last..matched.start()]) || !sink.push(placeholder.as_bytes()) {
            return false;
        }
        last = matched.end();
    }
    sink.push(&bytes[last..])
}

/// Blank scalar values under the root response/event keys whose values are
/// protocol metadata rather than model-authored content. The same carve-out is
/// used by buffered JSON and buffered SSE residual scans.
fn blank_top_level_structural_scalars(value: &mut Value) {
    if let Value::Object(map) = value {
        for (key, value) in map.iter_mut() {
            if is_top_level_structural_scalar(key, value) {
                *value = Value::String(String::new());
            }
        }
    }
}

/// Whether `value`, held by `key` directly in a root response/event object, is
/// a structural scalar (`STRUCTURAL_KEYS`) that scan-all detection, redaction,
/// and the residual re-scan all leave alone.
fn is_top_level_structural_scalar(key: &str, value: &Value) -> bool {
    STRUCTURAL_KEYS.contains(&key) && (value.is_string() || value.is_number())
}

/// [`collect_decoded_json_strings`] over the residual scan's view of one
/// response body or SSE event: a top-level structural scalar value is skipped
/// (exactly what [`blank_top_level_structural_scalars`] blanks), while its key
/// and every nested occurrence of a structural key name are still collected.
fn collect_decoded_json_strings_outside_structural<'a>(
    value: &'a Value,
    texts: &mut Vec<Cow<'a, str>>,
) {
    let Value::Object(map) = value else {
        collect_decoded_json_strings(value, texts);
        return;
    };
    for (key, value) in map {
        texts.push(Cow::Borrowed(key.as_str()));
        if !is_top_level_structural_scalar(key, value) {
            collect_decoded_json_strings(value, texts);
        }
    }
}

/// The classified `event:` name of one complete SSE event's lines, if it
/// carried one. Per the WHATWG spec the last `event:` field of an event wins,
/// matching `parse_sse_data_frames_checked`.
fn sse_event_name_of(lines: &[&str]) -> Option<SseEventName> {
    let mut name = None;
    for line in lines {
        let content = split_sse_line_terminator(line).0;
        if let Some(rest) = content.strip_prefix("event:") {
            name = Some(SseEventName::from_name(rest.trim()));
        }
    }
    name
}

/// Rewrite one SSE event's JSON `data:` payload straight into `output`.
///
/// Returns:
/// - `Some(false)` when the event is unchanged (nothing written; caller copies
///   the original lines);
/// - `Some(true)` when the rewritten event was framed/serialized into `output`;
/// - `None` when construction was refused (overflow, serialization failure).
///
/// The rewritten JSON and event framing are written THROUGH the ceiling-aware
/// sink from the first byte — never as a complete would-be event `String`
/// beside it (GHSA-pwcm-6rh8-f2gh). Placeholder expansion and JSON escaping
/// that amplify past the ceiling are therefore refused DURING construction.
fn rewrite_sse_json_event_into(
    output: &mut crate::proxy::response_buffer_budget::BoundedResponseBodySink,
    lines: &[&str],
    mutate: impl FnOnce(&mut Value),
) -> Option<bool> {
    let mut data_lines = Vec::new();
    let mut payloads = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let content = split_sse_line_terminator(line).0;
        if let Some(data) = content
            .strip_prefix("data: ")
            .or_else(|| content.strip_prefix("data:"))
        {
            data_lines.push(idx);
            payloads.push(data);
        }
    }
    if payloads.is_empty() {
        return Some(false);
    }

    let joined = payloads.join("\n");
    let trimmed = joined.trim();
    if trimmed.is_empty() || trimmed == "[DONE]" {
        return Some(false);
    }
    let Ok(mut json) = serde_json::from_str::<Value>(trimmed) else {
        // Unparseable data payloads are left untouched, matching the unbounded
        // rewriter and the historical no-op semantics for non-JSON frames.
        return Some(false);
    };
    let original = json.clone();
    mutate(&mut json);
    if json == original {
        return Some(false);
    }

    let first_data_line = data_lines[0];
    // Whether the last line written ended in a lone CR. Dropping the later data
    // lines can place such a line directly before a blank line terminated by LF;
    // written as-is, the pair would merge into one CRLF and the blank line that
    // dispatches this event would disappear.
    let mut wrote_lone_cr = false;
    for (idx, line) in lines.iter().enumerate() {
        if idx == first_data_line {
            let ending = split_sse_line_terminator(line).1;
            if !output.push(b"data: ") {
                return None;
            }
            // Serialize the rewritten frame directly into the sink. An amplifying
            // rewrite (placeholder expansion, JSON escaping) stops at the ceiling
            // instead of materialising a complete over-budget event first.
            if serde_json::to_writer(&mut *output, &json).is_err() {
                return None;
            }
            if !ending.is_empty() && !output.push(ending.as_bytes()) {
                return None;
            }
            wrote_lone_cr = ending == "\r";
        } else if data_lines.binary_search(&idx).is_err() {
            // Write that LF blank line as CRLF so it stays its own line.
            if wrote_lone_cr && line.starts_with('\n') && !output.push(b"\r") {
                return None;
            }
            if !output.push(line.as_bytes()) {
                return None;
            }
            wrote_lone_cr = split_sse_line_terminator(line).1 == "\r";
        }
    }
    Some(true)
}

/// Apply an event-level rewrite across a buffered SSE body while preserving
/// event order, non-data fields, separators, and CR/LF/CRLF framing.
///
/// Lines are split exactly as the shared SSE parser splits them (leading BOMs
/// set aside, then CRLF, LF, or a lone CR), so an event the parser inspected is
/// the event rewritten here. Leading BOMs are copied through unchanged.
fn rewrite_sse_events<'a>(
    body: &'a str,
    mut rewrite_event: impl FnMut(&[&'a str]) -> Option<String>,
) -> (String, bool) {
    let mut output = String::with_capacity(body.len());
    let events = strip_sse_boms(body);
    output.push_str(&body[..body.len() - events.len()]);
    let mut event_lines: Vec<&'a str> = Vec::new();
    for line in sse_lines_inclusive(events) {
        event_lines.push(line);
        let content = split_sse_line_terminator(line).0;
        if content.is_empty() {
            if let Some(rewritten) = rewrite_event(&event_lines) {
                output.push_str(&rewritten);
            } else {
                for original in &event_lines {
                    output.push_str(original);
                }
            }
            event_lines.clear();
        }
    }
    if !event_lines.is_empty() {
        if let Some(rewritten) = rewrite_event(&event_lines) {
            output.push_str(&rewritten);
        } else {
            for original in &event_lines {
                output.push_str(original);
            }
        }
    }

    let modified = output != body;
    (output, modified)
}

/// Ceiling-bounded SSE rewrite: each event is serialized/framed into the sink
/// from the first output byte.
///
/// The client-visible replacement is assembled one event at a time, so the only
/// full-size representation alive at any moment is the bounded output itself —
/// never a complete rewritten event `String` that a bounded copy would measure
/// afterwards (GHSA-pwcm-6rh8-f2gh). Per-event parse state is still derived from
/// the already-charged input and is bounded by one event of that input.
///
/// `rewrite_event` returns:
/// - `Some(false)` when the event is unchanged (caller copies original lines);
/// - `Some(true)` when the rewriter already wrote the replacement into `output`;
/// - `None` when construction was refused.
///
/// `modified` is true when at least one event was rewritten.
///
/// `None` means a write was refused; the caller must leave the response
/// unchanged / fail closed per its own contract.
fn rewrite_sse_events_bounded<'a>(
    body: &'a str,
    ceiling: usize,
    mut rewrite_event: impl FnMut(
        &mut crate::proxy::response_buffer_budget::BoundedResponseBodySink,
        &[&'a str],
    ) -> Option<bool>,
) -> Option<(Vec<u8>, bool)> {
    use crate::proxy::response_buffer_budget::BoundedResponseBodySink;

    fn flush_event(
        output: &mut BoundedResponseBodySink,
        modified: &mut bool,
        event_lines: &[&str],
        rewritten: Option<bool>,
    ) -> bool {
        match rewritten {
            Some(true) => {
                *modified = true;
                true
            }
            Some(false) => {
                for original in event_lines {
                    if !output.push(original.as_bytes()) {
                        return false;
                    }
                }
                true
            }
            None => false,
        }
    }

    let mut output = BoundedResponseBodySink::with_ceiling(ceiling);
    let mut modified = false;
    // Same BOM policy and line splitting as `rewrite_sse_events`; leading BOMs
    // are copied through unchanged.
    let events = strip_sse_boms(body);
    if !output.push(&body.as_bytes()[..body.len() - events.len()]) {
        return None;
    }
    let mut event_lines: Vec<&'a str> = Vec::new();
    for line in sse_lines_inclusive(events) {
        event_lines.push(line);
        let content = split_sse_line_terminator(line).0;
        if content.is_empty() {
            let rewritten = rewrite_event(&mut output, &event_lines);
            if !flush_event(&mut output, &mut modified, &event_lines, rewritten) {
                return None;
            }
            event_lines.clear();
        }
    }
    if !event_lines.is_empty() {
        let rewritten = rewrite_event(&mut output, &event_lines);
        if !flush_event(&mut output, &mut modified, &event_lines, rewritten) {
            return None;
        }
    }

    Some((output.finish()?, modified))
}

/// Return the byte offset immediately after a JSON string beginning at
/// `start`. The containing payload has already passed `serde_json` parsing;
/// `None` still fails the residual check closed rather than guessing at spans.
fn json_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut index = start + 1;
    while let Some(byte) = bytes.get(index) {
        match byte {
            b'\\' => index = index.checked_add(2)?,
            b'"' => return index.checked_add(1),
            _ => index += 1,
        }
    }
    None
}

fn skip_json_whitespace(bytes: &[u8], mut index: usize) -> usize {
    while bytes
        .get(index)
        .is_some_and(|byte| matches!(byte, b' ' | b'\n' | b'\r' | b'\t'))
    {
        index += 1;
    }
    index
}

/// Return the byte offset immediately after one JSON value. The caller only
/// asks for values in a payload already parsed by `serde_json`.
fn json_value_end(bytes: &[u8], start: usize) -> Option<usize> {
    match bytes.get(start)? {
        b'"' => json_string_end(bytes, start),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut index = start;
            while let Some(byte) = bytes.get(index) {
                match byte {
                    b'"' => index = json_string_end(bytes, index)?,
                    b'{' | b'[' => {
                        depth = depth.checked_add(1)?;
                        index += 1;
                    }
                    b'}' | b']' => {
                        depth = depth.checked_sub(1)?;
                        index += 1;
                        if depth == 0 {
                            return Some(index);
                        }
                    }
                    _ => index += 1,
                }
            }
            None
        }
        _ => {
            let mut index = start;
            while bytes.get(index).is_some_and(|byte| {
                !matches!(byte, b' ' | b'\n' | b'\r' | b'\t' | b',' | b'}' | b']')
            }) {
                index += 1;
            }
            (index > start).then_some(index)
        }
    }
}

/// Locate exact byte spans of string/number values held by structural keys in
/// the root JSON object. Scanning the original serialization preserves
/// contextual whitespace for the residual raw pass. For duplicate object
/// members, a scalar is maskable only when it is the last occurrence of its
/// structural key, matching the `serde_json::Value` that redaction actually
/// inspected. A later non-scalar leaves no maskable span for that key, so no
/// overwritten duplicate value is hidden from residual detection.
fn top_level_structural_scalar_spans(
    raw: &str,
    json: &Value,
) -> Option<[Option<std::ops::Range<usize>>; STRUCTURAL_KEY_COUNT]> {
    if !json.is_object() {
        return Some(std::array::from_fn(|_| None));
    }

    let bytes = raw.as_bytes();
    let mut index = skip_json_whitespace(bytes, 0);
    if bytes.get(index) != Some(&b'{') {
        return None;
    }
    index += 1;
    // One slot per known structural key records the scalar span from its last
    // root-object occurrence. A later non-scalar explicitly clears the slot:
    // serde retains that later value, so no earlier scalar was inspected by
    // the structural redactor and none may be hidden from the raw pass. The
    // fixed array avoids per-key strings and heap growth on the response path.
    let mut last_scalar_spans: [Option<std::ops::Range<usize>>; STRUCTURAL_KEY_COUNT] =
        std::array::from_fn(|_| None);

    loop {
        index = skip_json_whitespace(bytes, index);
        if bytes.get(index) == Some(&b'}') {
            break;
        }

        let key_start = index;
        let key_end = json_string_end(bytes, key_start)?;
        let raw_key = raw.get(key_start..key_end)?;
        let key: Cow<'_, str> = if raw_key.as_bytes().contains(&b'\\') {
            Cow::Owned(serde_json::from_str::<String>(raw_key).ok()?)
        } else {
            Cow::Borrowed(raw_key.get(1..raw_key.len().checked_sub(1)?)?)
        };

        index = skip_json_whitespace(bytes, key_end);
        if bytes.get(index) != Some(&b':') {
            return None;
        }
        index = skip_json_whitespace(bytes, index + 1);
        let value_start = index;
        let value_end = json_value_end(bytes, value_start)?;

        if let Some(key_index) = STRUCTURAL_KEYS
            .iter()
            .position(|structural| *structural == key.as_ref())
        {
            last_scalar_spans[key_index] = match bytes.get(value_start) {
                Some(b'"' | b'-' | b'0'..=b'9') => Some(value_start..value_end),
                _ => None,
            };
        }

        index = skip_json_whitespace(bytes, value_end);
        match bytes.get(index) {
            Some(b',') => index += 1,
            Some(b'}') => break,
            _ => return None,
        }
    }

    Some(last_scalar_spans)
}

/// Mask top-level structural scalar bytes in one SSE event without otherwise
/// changing its data fields, duplicate JSON members, whitespace, or framing.
fn mask_sse_event_structural_scalars(lines: &[&str]) -> Result<Option<String>, ()> {
    let mut fragments = vec![None; lines.len()];
    let mut payloads = Vec::new();
    let mut joined_len = 0usize;

    for (line_index, line) in lines.iter().enumerate() {
        let content = split_sse_line_terminator(line).0;
        let payload_start = if content.starts_with("data: ") {
            6
        } else if content.starts_with("data:") {
            5
        } else {
            continue;
        };
        let payload = content.get(payload_start..).ok_or(())?;
        if !payloads.is_empty() {
            joined_len = joined_len.checked_add(1).ok_or(())?;
        }
        fragments[line_index] = Some((payload_start, joined_len, payload.len()));
        joined_len = joined_len.checked_add(payload.len()).ok_or(())?;
        payloads.push(payload);
    }

    if payloads.is_empty() {
        return Ok(None);
    }
    let joined = payloads.join("\n");
    let trimmed = joined.trim();
    if trimmed.is_empty() || trimmed == "[DONE]" {
        return Ok(None);
    }
    let json = serde_json::from_str::<Value>(trimmed).map_err(|_| ())?;
    let spans = top_level_structural_scalar_spans(&joined, &json).ok_or(())?;
    if spans.iter().all(Option::is_none) {
        return Ok(None);
    }

    // One byte per joined payload byte, bounded by the already-enforced
    // `max_scan_bytes`. Keeping a flat mask makes this O(body + spans), even
    // for attacker-controlled events with many data lines or root members.
    let mut mask = vec![false; joined.len()];
    for span in spans.into_iter().flatten() {
        let range = structural_mask_range(joined.as_bytes(), span);
        mask.get_mut(range).ok_or(())?.fill(true);
    }

    let mut output = String::with_capacity(lines.iter().map(|line| line.len()).sum());
    for (line_index, line) in lines.iter().enumerate() {
        let Some((payload_start, joined_start, payload_len)) = fragments[line_index] else {
            output.push_str(line);
            continue;
        };
        let mut bytes = line.as_bytes().to_vec();
        for offset in 0..payload_len {
            if mask.get(joined_start + offset).copied().ok_or(())? {
                *bytes.get_mut(payload_start + offset).ok_or(())? = b' ';
            }
        }
        output.push_str(std::str::from_utf8(&bytes).map_err(|_| ())?);
    }
    Ok(Some(output))
}

/// The bytes of one structural scalar span to mask: a string keeps its quotes
/// (so the surrounding JSON stays well-formed), a number is masked whole.
fn structural_mask_range(bytes: &[u8], span: std::ops::Range<usize>) -> std::ops::Range<usize> {
    if span.end > span.start + 1
        && bytes.get(span.start) == Some(&b'"')
        && bytes.get(span.end - 1) == Some(&b'"')
    {
        span.start + 1..span.end - 1
    } else {
        span
    }
}

/// Mask top-level structural scalar values in a buffered JSON body with
/// spaces, the raw-pass view scan-all detection shares with the SSE residual
/// scan. Duplicate members, whitespace, and every other byte are unchanged.
/// `None` when the root object cannot be walked, so the caller keeps the
/// unmasked result (fail closed).
fn mask_json_top_level_structural_scalars(raw: &str, json: &Value) -> Option<String> {
    let spans = top_level_structural_scalar_spans(raw, json)?;
    if spans.iter().all(Option::is_none) {
        return None;
    }
    let mut bytes = raw.as_bytes().to_vec();
    for span in spans.into_iter().flatten() {
        let range = structural_mask_range(raw.as_bytes(), span);
        bytes.get_mut(range)?.fill(b' ');
    }
    // Every byte of a masked span is replaced, so a multi-byte character is
    // never split.
    String::from_utf8(bytes).ok()
}

/// Mask structural scalar spans across a complete buffered SSE body. Any
/// unexpected parse or offset failure returns `None` so enforcement fails
/// closed instead of scanning an incomplete sanitized representation.
fn mask_sse_top_level_structural_scalars(body: &str) -> Option<String> {
    let mut failed = false;
    let (output, _) = rewrite_sse_events(body, |lines| {
        match mask_sse_event_structural_scalars(lines) {
            Ok(rewritten) => rewritten,
            Err(()) => {
                failed = true;
                None
            }
        }
    });
    (!failed).then_some(output)
}

/// Collect every decoded JSON token for `ScanMode::All` detection so the
/// decoded walker matches the coverage of the original raw-body scan.
///
/// Serde has already resolved `\uXXXX` and other JSON string escapes here, so
/// detection sees the same text the client will receive after parsing — the
/// coverage gap issue #1720 closed.
///
/// Collected, mirroring the raw-body scan this supplements:
/// - String values (borrowed `&str`).
/// - Object keys (borrowed `&str`) — e.g. `{"a@b.com":"ok"}`, whose key the raw
///   scan caught but a values-only walk would drop.
/// - Numeric scalars, stringified to owned `String` — e.g. a numeric SSN
///   `{"ssn":123456789}` or credit-card number, which a `&str`-only walk cannot
///   see. Numbers are the load-bearing scalar case for PII.
///
/// Booleans and null are intentionally skipped: their canonical forms
/// (`true`/`false`/`null`) carry no PII, so collecting them would only add
/// noise. The walker yields `Cow<str>` (`Borrowed` for strings/keys, `Owned`
/// for stringified numbers) so number text is included without allocating for
/// the common string case.
fn collect_decoded_json_strings<'a>(value: &'a Value, texts: &mut Vec<Cow<'a, str>>) {
    match value {
        Value::String(text) => texts.push(Cow::Borrowed(text.as_str())),
        Value::Number(n) => texts.push(Cow::Owned(n.to_string())),
        Value::Array(items) => {
            for item in items {
                collect_decoded_json_strings(item, texts);
            }
        }
        Value::Object(map) => {
            for (key, value) in map {
                // Scan object KEYS too, not just values: in `ScanMode::All` the
                // previous raw-body scan covered the whole serialized body
                // (including field names), so a blocked phrase / PII pattern in a
                // key like `{"user@example.com": "ok"}` must still be detected.
                texts.push(Cow::Borrowed(key.as_str()));
                collect_decoded_json_strings(value, texts);
            }
        }
        // Bool / Null carry no PII; deliberately dropped.
        _ => {}
    }
}

/// Collect all completion text strings from one response document.
///
/// The last arms cover the shapes that are not an OpenAI-style object: Cohere
/// v1's top-level `text` / echoed `chat_history[]`, and Hugging Face TGI, whose
/// completion document has no object root at all.
///
/// Field-for-field mirror of `redact_response_json`: a field read here and not
/// rewritten there turns a redactable match into a refusal.
fn collect_document_texts<'a>(json: &'a Value, texts: &mut Vec<Cow<'a, str>>) {
    // OpenAI legacy completions.
    if let Some(choices) = json.get("choices").and_then(Value::as_array) {
        for choice in choices {
            collect_string_value(choice.get("text"), texts);
        }
    }

    // Every assistant message, wherever the provider puts it: OpenAI
    // `choices[].message` (and buffered delta-shaped payloads), Cohere v2 and
    // Ollama `message`.
    visit_assistant_messages(json, &mut |message| collect_message_texts(message, texts));

    // OpenAI Responses API buffered output.
    collect_string_value(json.get("output_text"), texts);
    if let Some(output) = json.get("output").and_then(Value::as_array) {
        for item in output {
            collect_output_item(item, texts);
        }
    }

    // Amazon Bedrock Converse: output.message.content[].text. Here `output`
    // is an object, not the Responses API array handled just above, so
    // `Value::get` on a key cannot confuse the two shapes. Converse content
    // blocks carry no `type` discriminator, which `content_part_text`
    // already accepts.
    if let Some(message) = json.get("output").and_then(|output| output.get("message")) {
        collect_content_value(message.get("content"), texts);
        // Converse blocks that are not text: a `toolUse` block's invoked
        // `name` and decoded `input` document (executable content), and a
        // `reasoningContent` block's `reasoningText.text`.
        if let Some(blocks) = message.get("content").and_then(Value::as_array) {
            for block in blocks {
                if let Some(tool_use) = block.get("toolUse") {
                    collect_string_value(tool_use.get("name"), texts);
                    collect_decoded_argument_value(tool_use.get("input"), texts);
                }
                collect_string_value(
                    block
                        .get("reasoningContent")
                        .and_then(|reasoning| reasoning.get("reasoningText"))
                        .and_then(|reasoning| reasoning.get("text")),
                    texts,
                );
            }
        }
    }

    // Anthropic: content[].text, joining adjacent text blocks.
    if let Some(content) = json.get("content").and_then(|c| c.as_array()) {
        push_joined_adjacent_texts(
            content.iter().map(|block| {
                if block.get("type").and_then(|t| t.as_str()) == Some("text") {
                    block.get("text").and_then(|t| t.as_str())
                } else {
                    None
                }
            }),
            texts,
        );
        // Anthropic tool-use blocks: the invoked `name` and the `input`
        // document the client executes. Both are model-authored and
        // client-visible, and `input` is executable content — a leaked
        // account number in a tool argument reaches the tool caller just as
        // surely as one in prose. Read untyped, exactly as
        // `ai_semantic_firewall`'s `$.content[*].name` / `$.content[*].input`
        // are, so the `tool_use` / `server_tool_use` / `mcp_tool_use`
        // spellings (and any added later) are all covered. One level: a
        // block contributes its own two fields and nothing recurses back
        // into the content array.
        for block in content {
            collect_string_value(block.get("name"), texts);
            collect_decoded_argument_value(block.get("input"), texts);
            // Extended-thinking blocks carry the model's reasoning in
            // `thinking`; it is delivered to the client like prose.
            collect_string_value(block.get("thinking"), texts);
        }
    }

    // Google Gemini: candidates[].content.parts[].text, joined per candidate.
    if let Some(candidates) = json.get("candidates").and_then(|c| c.as_array()) {
        for candidate in candidates {
            let parts = one_or_many(candidate.get("content").and_then(|c| c.get("parts")));
            push_joined_adjacent_texts(
                parts
                    .iter()
                    .map(|part| part.get("text").and_then(|t| t.as_str())),
                texts,
            );
            // Gemini's spelling of a tool call: the invoked name plus
            // the `args` document, which arrives already decoded rather
            // than as the serialized string OpenAI and Anthropic use.
            // The streamed path has reassembled both since #4905; this
            // is the buffered `generateContent` counterpart.
            for part in parts {
                let Some(call) = part.get("functionCall") else {
                    continue;
                };
                collect_string_value(call.get("name"), texts);
                collect_decoded_argument_value(call.get("args"), texts);
            }
        }
    }

    // Amazon Bedrock Titan text generation: `results[].outputText`. One
    // level — a result contributes its own completion string.
    if let Some(results) = json.get("results").and_then(Value::as_array) {
        for result in results {
            collect_string_value(result.get("outputText"), texts);
        }
    }

    // Ollama `/api/generate`: the whole completion is the top-level
    // `response` string.
    collect_string_value(json.get("response"), texts);

    // The reasoning `/api/generate` returns beside it (`think: true`).
    collect_string_value(json.get("thinking"), texts);

    // Text generation documents with one completion string per result: Hugging
    // Face TGI `/generate`, Bedrock Meta Llama, Bedrock Mistral, and Cohere
    // `/generate` (also Bedrock Cohere Command).
    collect_string_value(json.get("generated_text"), texts);
    collect_string_value(json.get("generation"), texts);
    for results in ["outputs", "generations"] {
        if let Some(results) = json.get(results).and_then(Value::as_array) {
            for result in results {
                collect_string_value(result.get("text"), texts);
            }
        }
    }

    collect_cohere_completion_texts(json, texts);
    collect_tgi_generated_texts(json, texts);
}

/// The completion texts of one OpenAI Responses API output item. The others are
/// read by [`collect_item_side_texts`].
fn collect_output_item<'a>(item: &'a Value, texts: &mut Vec<Cow<'a, str>>) {
    visit_output_item_fields(item, &mut |field, _, value| match field {
        OutputItemField::ToolName => collect_string_value(Some(value), texts),
        OutputItemField::ToolInput if value.is_string() => {
            collect_argument_value(Some(value), texts);
        }
        OutputItemField::ToolInput => collect_decoded_argument_value(Some(value), texts),
        OutputItemField::ToolResult | OutputItemField::ToolDefinitions => {}
        // A `reasoning` item's `summary[]` parts are client-visible
        // `summary_text` strings.
        OutputItemField::Parts => collect_content_value(Some(value), texts),
    });
}

/// The texts beside the completion, in a response document or in one event of a
/// Responses API stream: what the tools the provider ran returned, the tools a
/// server offers, the sources an answer cites, and why a response failed.
///
/// Kept apart from the completion texts, because they are not part of the
/// completion that `max_completion_length` limits.
fn collect_side_texts<'a>(json: &'a Value, texts: &mut Vec<Cow<'a, str>>) {
    for document in std::iter::once(json).chain(embedded_response_document(json)) {
        let items = document.get("output").and_then(Value::as_array);
        for item in items.into_iter().flatten() {
            collect_item_side_texts(item, texts);
        }
        collect_block_side_texts(document, texts);
        collect_string_value(response_error_message(document), texts);
    }
    visit_responses_event_fields(json, &mut |field, _, value| match field {
        ResponsesEventField::Item => collect_item_side_texts(value, texts),
        ResponsesEventField::Part => collect_part_annotations(value, texts),
        ResponsesEventField::Annotation => collect_annotation(value, texts),
        ResponsesEventField::Text | ResponsesEventField::Arguments => {}
    });
}

/// What the tools that the provider ran returned, the code that Gemini ran, and
/// the sources that the answer cites, in the dialects that answer in blocks or
/// parts: Anthropic `content[]`, Bedrock Converse `output.message.content[]`, and
/// Gemini `candidates[].content.parts[]`, whose sources are in the candidate.
fn collect_block_side_texts<'a>(document: &'a Value, texts: &mut Vec<Cow<'a, str>>) {
    let converse = document
        .get("output")
        .and_then(|output| output.get("message"))
        .and_then(|message| message.get("content"));
    let gemini = document
        .get("candidates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|candidate| candidate.get("content"))
        .flat_map(|content| one_or_many(content.get("parts")));
    let collect = |value: ContextValue<'a>, texts: &mut Vec<Cow<'a, str>>| {
        // Often a JSON document in a string, like tool input.
        value.each_string(&mut |text| collect_argument_text(text, texts));
    };
    for part in gemini.clone() {
        visit_gemini_tool_json(part, &mut |_, _, value| collect(value, texts));
    }
    let candidates = document.get("candidates").and_then(Value::as_array);
    for candidate in candidates.into_iter().flatten() {
        visit_candidate_sources(candidate, &mut |_, _, text| texts.push(text));
    }
    let blocks = [document.get("content"), converse]
        .into_iter()
        .flatten()
        .filter_map(Value::as_array)
        .flatten();
    for block in blocks.clone() {
        visit_block_citations(block, &mut |_, text| texts.push(Cow::Borrowed(text)));
    }
    for block in blocks.chain(gemini) {
        visit_tool_output(block, &mut |_, _, value| collect(value, texts));
        for content in tool_output_contents(block) {
            collect_joined_result_parts(content, texts);
        }
    }
}

fn collect_item_side_texts<'a>(item: &'a Value, texts: &mut Vec<Cow<'a, str>>) {
    visit_output_item_fields(item, &mut |field, _, value| match field {
        // Often a JSON document in a string, like tool input.
        OutputItemField::ToolResult => {
            visit_tool_result_strings(value, &mut |text| collect_argument_text(text, texts));
            collect_joined_result_parts(value, texts);
        }
        OutputItemField::ToolDefinitions => {
            visit_tool_descriptions(value, &mut |text| texts.push(Cow::Borrowed(text)));
        }
        OutputItemField::Parts => {
            for part in value.as_array().into_iter().flatten() {
                collect_part_annotations(part, texts);
            }
        }
        OutputItemField::ToolName | OutputItemField::ToolInput => {}
    });
}

/// Push each run of adjacent text parts in one list of a tool result as one
/// text, as the parts of an answer are joined, so that a match across two parts
/// is found. Redaction cannot rewrite such a match, so the residual re-scan
/// refuses the response.
///
/// The parts are also read one by one, by the callers of this function. Only the
/// members in which a provider puts parts are entered: the `content` of a typed
/// object or of its `source`, and that of Bedrock's `document` and `searchResult`.
/// Everything else is the tool's own JSON, in which the entries of a list are
/// separate records.
fn collect_joined_result_parts<'a>(value: &'a Value, texts: &mut Vec<Cow<'a, str>>) {
    match value {
        Value::Array(items) => {
            let mut runs = Vec::new();
            push_joined_adjacent_texts(items.iter().map(result_part_text), &mut runs);
            for run in runs {
                // A borrowed run is a single part.
                if let Cow::Owned(joined) = run {
                    collect_decoded_text(&joined, texts);
                    texts.push(Cow::Owned(joined));
                }
            }
            for item in items {
                collect_joined_result_parts(item, texts);
            }
        }
        Value::Object(members) => {
            let content = |holder: &'a Value| holder.get("content");
            let typed = members.get("type").is_some_and(Value::is_string);
            let parts = [
                members.get("content").filter(|_| typed),
                members.get("source").filter(|_| typed).and_then(content),
                members
                    .get("document")
                    .and_then(|document| document.get("source"))
                    .and_then(content),
                members.get("searchResult").and_then(content),
            ];
            for content in parts.into_iter().flatten() {
                collect_joined_result_parts(content, texts);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// The text of one text part in a tool result: a part of a text `type`, or the
/// Bedrock Converse part whose only member is `text`. An entry with other members
/// and no `type`, such as a file search hit, is a result of its own.
fn result_part_text(part: &Value) -> Option<&str> {
    let is_text_part = match part.get("type") {
        Some(part_type) => matches!(
            part_type.as_str(),
            Some("text" | "input_text" | "output_text")
        ),
        None => part.as_object().is_some_and(|part| part.len() == 1),
    };
    if !is_text_part {
        return None;
    }
    part.get("text").and_then(Value::as_str)
}

fn collect_part_annotations<'a>(part: &'a Value, texts: &mut Vec<Cow<'a, str>>) {
    for annotation in part_annotations(part) {
        collect_annotation(annotation, texts);
    }
}

fn collect_annotation<'a>(annotation: &'a Value, texts: &mut Vec<Cow<'a, str>>) {
    visit_annotation_texts(annotation, &mut |_, text| texts.push(Cow::Borrowed(text)));
}

/// Collect the output one stream event hands over whole: the `*.done`, part,
/// item, and lifecycle events of the Responses API, which repeat what the delta
/// events streamed; the tool calls and the terminal response of a Cohere v1
/// stream; and a `choices[].message` in place of a delta.
///
/// The client receives these copies beside the fragments, so a value redacted in
/// a fragment must be redacted here too.
fn collect_finished_frame_texts<'a>(frame: &'a Value, texts: &mut Vec<Cow<'a, str>>) {
    if let Some(choices) = frame.get("choices").and_then(Value::as_array) {
        for message in choices.iter().filter_map(|choice| choice.get("message")) {
            collect_message_texts(message, texts);
        }
    }
    visit_responses_event_fields(frame, &mut |field, _, value| match field {
        ResponsesEventField::Text => collect_string_value(Some(value), texts),
        ResponsesEventField::Arguments => collect_argument_value(Some(value), texts),
        ResponsesEventField::Part => collect_content_parts(std::slice::from_ref(value), texts),
        ResponsesEventField::Item => collect_output_item(value, texts),
        ResponsesEventField::Annotation => {}
    });
    if cohere_v1_event_type(frame).is_some() {
        collect_cohere_tool_calls(frame, texts);
    }
    if let Some(response) = embedded_response_document(frame) {
        collect_document_texts(response, texts);
    }
}

/// Every model-authored field of one assistant message.
fn collect_message_texts<'a>(message: &'a Value, texts: &mut Vec<Cow<'a, str>>) {
    visit_message_fields(message, &mut |field, value| match field {
        MessageField::Content => collect_content_value(Some(value), texts),
        MessageField::Text | MessageField::ToolName => collect_string_value(Some(value), texts),
        MessageField::ToolArguments if value.is_string() => {
            collect_argument_value(Some(value), texts);
        }
        MessageField::ToolArguments | MessageField::Document => {
            collect_decoded_argument_value(Some(value), texts);
        }
    });
}

/// Resident bytes of the texts that are joined copies rather than borrows of the
/// response document.
fn owned_text_capacity<'t, 'a: 't>(texts: impl Iterator<Item = &'t Cow<'a, str>>) -> usize {
    texts
        .map(|text| match text {
            Cow::Owned(owned) => owned.capacity(),
            Cow::Borrowed(_) => 0,
        })
        .fold(0usize, usize::saturating_add)
}

fn collect_string_value<'a>(value: Option<&'a Value>, texts: &mut Vec<Cow<'a, str>>) {
    if let Some(text) = value.and_then(Value::as_str) {
        texts.push(Cow::Borrowed(text));
    }
}

/// Client-visible text carried by one content-array part: the first of
/// [`CONTENT_PART_TEXT_MEMBERS`] it has. A part carrying none is not
/// text-bearing.
fn content_part_text(part: &Value) -> Option<&str> {
    CONTENT_PART_TEXT_MEMBERS
        .iter()
        .find_map(|name| part.get(*name).and_then(Value::as_str))
}

/// Push each run of adjacent text-bearing parts as one joined fragment so
/// detection and length limits see the logical completion a client renders —
/// a match or length overflow split across adjacent parts cannot hide at part
/// boundaries. A non-text part (e.g. an image) breaks adjacency. Single-part
/// runs stay borrowed; only multi-part runs allocate.
fn push_joined_adjacent_texts<'a>(
    parts: impl Iterator<Item = Option<&'a str>>,
    texts: &mut Vec<Cow<'a, str>>,
) {
    let mut run: Vec<&'a str> = Vec::new();
    for part in parts {
        match part {
            Some(text) => run.push(text),
            None => flush_joined_text_run(&mut run, texts),
        }
    }
    flush_joined_text_run(&mut run, texts);
}

fn flush_joined_text_run<'a>(run: &mut Vec<&'a str>, texts: &mut Vec<Cow<'a, str>>) {
    if run.len() == 1 {
        texts.push(Cow::Borrowed(run[0]));
    } else if !run.is_empty() {
        texts.push(Cow::Owned(run.concat()));
    }
    run.clear();
}

fn collect_content_value<'a>(value: Option<&'a Value>, texts: &mut Vec<Cow<'a, str>>) {
    let Some(value) = value else {
        return;
    };
    if let Some(text) = value.as_str() {
        texts.push(Cow::Borrowed(text));
        return;
    }
    if let Some(parts) = value.as_array() {
        collect_content_parts(parts, texts);
    }
}

fn collect_content_parts<'a>(parts: &'a [Value], texts: &mut Vec<Cow<'a, str>>) {
    let answer = answer_parts(parts, |part| content_part_text(part).is_some());
    push_joined_adjacent_texts(answer.map(content_part_text), texts);
    // A reasoning part carries its text under `thinking`: a string (Cohere v2)
    // or nested text parts (Mistral). Rendered apart from the answer, so it is
    // not joined with the text parts beside it.
    for part in parts {
        collect_content_value(part.get("thinking"), texts);
    }
}

/// Cohere v1 `/chat` and `/generate` completion text: the top-level `text`
/// field and requested `tool_calls[]`, plus the `chat_history[]` turns the API
/// echoes back to the client.
///
/// A turn's `role` is `USER` / `CHATBOT` / `SYSTEM` / `TOOL`, and Cohere spells
/// it in either case. Unlike the request-side readers this mirrors, this plugin
/// has no `exclude_roles` knob, so the role gates nothing here and there is no
/// case-sensitive comparison to get wrong: every echoed turn is client-visible,
/// so every turn's `message` is scanned whatever its role says. Bounded to one
/// level — a turn contributes its own `message` string and nothing recurses.
fn collect_cohere_completion_texts<'a>(json: &'a Value, texts: &mut Vec<Cow<'a, str>>) {
    collect_string_value(json.get("text"), texts);
    collect_cohere_tool_calls(json, texts);
    let Some(history) = json.get("chat_history").and_then(Value::as_array) else {
        return;
    };
    for turn in history {
        collect_string_value(turn.get("message"), texts);
        collect_cohere_tool_calls(turn, texts);
    }
}

/// Cohere v1 `tool_calls[]`: the name and the decoded `parameters` document sit
/// on the call itself, with no `function` object around them.
fn collect_cohere_tool_calls<'a>(turn: &'a Value, texts: &mut Vec<Cow<'a, str>>) {
    let Some(tool_calls) = turn.get("tool_calls").and_then(Value::as_array) else {
        return;
    };
    for call in tool_calls {
        collect_string_value(call.get("name"), texts);
        collect_decoded_argument_value(call.get("parameters"), texts);
    }
}

/// Hugging Face TGI text generation: the completion is a top-level JSON ARRAY
/// of `{"generated_text": …}` objects rather than an object, so this arm reads
/// the document root itself rather than a field of it. One level, no recursion.
fn collect_tgi_generated_texts<'a>(json: &'a Value, texts: &mut Vec<Cow<'a, str>>) {
    let Some(items) = json.as_array() else {
        return;
    };
    for item in items {
        collect_string_value(item.get("generated_text"), texts);
    }
}

/// Tool/function `arguments` are a JSON document serialized into a string, so
/// scanning only the raw string lets JSON escapes (e.g. `\u0040` for `@`) hide
/// content the tool client will decode. Push the raw string and, when it
/// parses, every decoded token of the nested document — one bounded parse
/// under serde's recursion limit; deeper nested strings are not re-descended.
fn collect_argument_value<'a>(value: Option<&'a Value>, texts: &mut Vec<Cow<'a, str>>) {
    if let Some(text) = value.and_then(Value::as_str) {
        collect_argument_text(text, texts);
    }
}

fn collect_argument_text<'a>(text: &'a str, texts: &mut Vec<Cow<'a, str>>) {
    texts.push(Cow::Borrowed(text));
    collect_decoded_text(text, texts);
}

/// Every decoded token of a text that is a JSON document.
fn collect_decoded_text(text: &str, texts: &mut Vec<Cow<'_, str>>) {
    if let Ok(decoded) = serde_json::from_str::<Value>(text) {
        let mut decoded_texts: Vec<Cow<'_, str>> = Vec::new();
        collect_decoded_json_strings(&decoded, &mut decoded_texts);
        texts.extend(
            decoded_texts
                .into_iter()
                .map(|token| Cow::Owned(token.into_owned())),
        );
    }
}

/// Decoded-document variant of [`collect_argument_value`] for the tool
/// arguments providers deliver as JSON rather than as a serialized string — an
/// Anthropic `tool_use` block's `input` and a Gemini `functionCall`'s `args`.
///
/// There is no string to parse and no raw form the client ever sees, so only
/// the decoded tokens are collected. Strings stay borrowed from the response
/// document; nothing is allocated for the common case.
fn collect_decoded_argument_value<'a>(value: Option<&'a Value>, texts: &mut Vec<Cow<'a, str>>) {
    let Some(value) = value else {
        return;
    };
    collect_decoded_json_strings(value, texts);
}

/// String-accumulator variant of [`collect_argument_value`] for the SSE path,
/// which reassembles arguments across frames into owned `String`s first.
fn append_decoded_argument_texts(arguments: &str, texts: &mut Vec<String>) {
    if let Ok(decoded) = serde_json::from_str::<Value>(arguments) {
        let mut decoded_texts: Vec<Cow<'_, str>> = Vec::new();
        collect_decoded_json_strings(&decoded, &mut decoded_texts);
        texts.extend(decoded_texts.into_iter().map(Cow::into_owned));
    }
}

/// Collect decoded tool/function-argument tokens for the supported response
/// shapes, so `ScanMode::All` detection keeps parity with content mode: the
/// decoded-token and raw-body passes only ever see the serialized argument
/// string, in which JSON escapes still hide content until the nested document
/// is parsed.
fn collect_decoded_argument_tokens<'a>(json: &'a Value, texts: &mut Vec<Cow<'a, str>>) {
    for_each_argument_string(json, &mut |arguments| {
        collect_argument_text(arguments, texts)
    });
}

/// Visit every tool/function argument value in the supported buffered and SSE
/// response shapes. The traversal is deliberately shared by scan-all
/// redaction's shield/restore passes so both passes observe identical positions
/// without changing the surrounding arrays or objects.
///
/// A root array is visited element by element: each may be a stream frame.
fn for_each_argument_value(json: &mut Value, visitor: &mut impl FnMut(&mut Value)) {
    if let Some(frames) = json.as_array_mut() {
        for frame in frames {
            for_each_frame_argument_value(frame, visitor);
        }
        return;
    }
    for_each_frame_argument_value(json, visitor);
}

fn for_each_frame_argument_value(json: &mut Value, visitor: &mut impl FnMut(&mut Value)) {
    for_each_document_argument_value(json, visitor);
    visit_responses_event_fields_mut(json, &mut |field, _, value| match field {
        ResponsesEventField::Arguments => visitor(value),
        ResponsesEventField::Item => {
            if let Some(arguments) = value.get_mut("arguments") {
                visitor(arguments);
            }
        }
        ResponsesEventField::Text | ResponsesEventField::Part | ResponsesEventField::Annotation => {
        }
    });
    if let Some(response) = embedded_response_document_mut(json) {
        for_each_document_argument_value(response, visitor);
    }
    if json
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|event_type| event_type.ends_with("function_call_arguments.delta"))
        && let Some(delta) = json.get_mut("delta")
    {
        visitor(delta);
    }
}

fn for_each_document_argument_value(json: &mut Value, visitor: &mut impl FnMut(&mut Value)) {
    visit_assistant_messages_mut(json, &mut |message| {
        visit_message_fields_mut(message, &mut |field, value| {
            if field == MessageField::ToolArguments {
                visitor(value);
            }
        });
    });
    if let Some(output) = json.get_mut("output").and_then(Value::as_array_mut) {
        for item in output {
            if let Some(arguments) = item.get_mut("arguments") {
                visitor(arguments);
            }
        }
    }
}

/// Read-only twin of [`for_each_argument_value`]: visit every serialized
/// tool/function `arguments` string in the same positions.
fn for_each_argument_string<'a>(json: &'a Value, visitor: &mut impl FnMut(&'a str)) {
    let mut visit = |value: Option<&'a Value>| {
        if let Some(arguments) = value.and_then(Value::as_str) {
            visitor(arguments);
        }
    };
    if let Some(frames) = json.as_array() {
        for frame in frames {
            for_each_frame_argument(frame, &mut visit);
        }
        return;
    }
    for_each_frame_argument(json, &mut visit);
}

fn for_each_frame_argument<'a>(json: &'a Value, visit: &mut impl FnMut(Option<&'a Value>)) {
    for_each_document_argument(json, visit);
    visit_responses_event_fields(json, &mut |field, _, value| match field {
        ResponsesEventField::Arguments => visit(Some(value)),
        ResponsesEventField::Item => visit(value.get("arguments")),
        ResponsesEventField::Text | ResponsesEventField::Part | ResponsesEventField::Annotation => {
        }
    });
    if let Some(response) = embedded_response_document(json) {
        for_each_document_argument(response, visit);
    }
    if json
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|event_type| event_type.ends_with("function_call_arguments.delta"))
    {
        visit(json.get("delta"));
    }
}

fn for_each_document_argument<'a>(json: &'a Value, visit: &mut impl FnMut(Option<&'a Value>)) {
    visit_assistant_messages(json, &mut |message| {
        visit_message_fields(message, &mut |field, value| {
            if field == MessageField::ToolArguments {
                visit(Some(value));
            }
        });
    });
    if let Some(output) = json.get("output").and_then(Value::as_array) {
        for item in output {
            visit(item.get("arguments"));
        }
    }
}

/// Whether any serialized tool `arguments` document in `json` has duplicate
/// object members (or exhausts the bounded duplicate-member screen). The
/// decoded-argument passes read serde's collapsed tree, so an overwritten
/// member is invisible to them while the tool client still receives it.
fn argument_documents_are_ambiguous(json: &Value) -> bool {
    let mut ambiguous = false;
    for_each_argument_string(json, &mut |arguments| {
        ambiguous = ambiguous || crate::util::json_dup_keys::str_ambiguity(arguments).is_some();
    });
    ambiguous
}

fn optional_string<'a>(config: &'a Value, field: &'static str) -> Result<Option<&'a str>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    value
        .as_str()
        .map(Some)
        .ok_or_else(|| format!("ai_response_guard: `{field}` must be a string"))
}

fn optional_array<'a>(
    config: &'a Value,
    field: &'static str,
) -> Result<Option<&'a Vec<Value>>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    value
        .as_array()
        .map(Some)
        .ok_or_else(|| format!("ai_response_guard: `{field}` must be an array"))
}

fn optional_string_vec(config: &Value, field: &'static str) -> Result<Option<Vec<String>>, String> {
    let Some(values) = optional_array(config, field)? else {
        return Ok(None);
    };
    let mut out = Vec::with_capacity(values.len());
    for (idx, value) in values.iter().enumerate() {
        let Some(value) = value.as_str() else {
            return Err(format!(
                "ai_response_guard: `{field}[{idx}]` must be a string"
            ));
        };
        out.push(value.to_string());
    }
    Ok(Some(out))
}

fn optional_bool(config: &Value, field: &'static str) -> Result<Option<bool>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    value
        .as_bool()
        .map(Some)
        .ok_or_else(|| format!("ai_response_guard: `{field}` must be a boolean"))
}

fn optional_positive_usize(config: &Value, field: &'static str) -> Result<Option<usize>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    let Some(value) = value.as_u64() else {
        return Err(format!(
            "ai_response_guard: `{field}` must be an integer greater than zero"
        ));
    };
    if value == 0 {
        return Err(format!(
            "ai_response_guard: `{field}` must be greater than zero"
        ));
    }
    usize::try_from(value)
        .map(Some)
        .map_err(|_| format!("ai_response_guard: `{field}` is too large for this platform"))
}

fn optional_usize(config: &Value, field: &'static str) -> Result<Option<usize>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    let Some(value) = value.as_u64() else {
        return Err(format!(
            "ai_response_guard: `{field}` must be an unsigned integer"
        ));
    };
    usize::try_from(value)
        .map(Some)
        .map_err(|_| format!("ai_response_guard: `{field}` is too large for this platform"))
}

fn required_non_empty_string<'a>(
    value: &'a Value,
    list_field: &'static str,
    idx: usize,
    field: &'static str,
) -> Result<&'a str, String> {
    let Some(value) = value.get(field) else {
        return Err(format!(
            "ai_response_guard: `{list_field}[{idx}].{field}` is required"
        ));
    };
    let Some(value) = value.as_str() else {
        return Err(format!(
            "ai_response_guard: `{list_field}[{idx}].{field}` must be a string"
        ));
    };
    if value.is_empty() {
        return Err(format!(
            "ai_response_guard: `{list_field}[{idx}].{field}` must not be empty"
        ));
    }
    Ok(value)
}

/// Recursively redact matches in all string values within a JSON Value.
///
/// `STRUCTURAL_KEYS` (IDs, timestamps, model names, roles, token counts, etc.)
/// exists to protect *top-level* response fields whose scalar values may
/// incidentally match a PII regex (e.g. a `model` name or a dotted-quad-looking
/// `id`) from being corrupted. That protection is applied ONLY to a scalar
/// string held directly by a structural key at the top level of the body.
/// Below the top level, those same key names are author-controllable hiding
/// spots, so PII nested under them — e.g. `{"choices":[{"message":{"type":
/// "<PII>"}}]}` or `{"id":{"note":"<PII>"}}` — is still redacted. The walker
/// also always recurses into nested objects and arrays even under a top-level
/// structural key, so PII cannot be hidden by wrapping it in a container.
/// Without this, redaction was fail-open on the response side: PII was reported
/// as detected (`ai_response_guard_redacted` set) but forwarded to the client
/// unredacted purely because of attacker/model-controlled JSON structure.
///
/// Each string scalar is rewritten by [`redact_scalar_bounded`]: placeholders
/// are emitted literally (never expanded as capture-group references) and net
/// growth is charged against the pass's shared `budget`.
///
/// `top_level` is true only for the root object's direct fields.
fn redact_json_strings(
    value: &mut Value,
    pii_patterns: &[ContentPattern],
    blocked_phrases: &[ContentPattern],
    allowlist: &PiiAllowlist,
    top_level: bool,
    budget: &RedactionBudget,
) {
    match value {
        Value::String(s) => {
            let result = redact_scalar_bounded(
                s,
                pii_patterns.iter().chain(blocked_phrases.iter()),
                allowlist,
                budget,
            );
            if result != *s {
                *s = result;
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_strings(
                    item,
                    pii_patterns,
                    blocked_phrases,
                    allowlist,
                    false,
                    budget,
                );
            }
        }
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                // Preserve only top-level structural scalar strings (model
                // name, IDs, roles, token counts). Always recurse into nested
                // objects/arrays, and never skip nested occurrences of these
                // key names, so PII cannot hide under a structural key.
                if top_level && STRUCTURAL_KEYS.contains(&k.as_str()) && val.is_string() {
                    continue;
                }
                redact_json_strings(val, pii_patterns, blocked_phrases, allowlist, false, budget);
            }
        }
        _ => {}
    }
}
