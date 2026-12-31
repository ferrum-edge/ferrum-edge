//! AI Request Guard Plugin
//!
//! Validates and constrains AI/LLM API requests before they reach the backend,
//! preventing expensive mistakes and enforcing organizational policy at the
//! gateway layer.
//!
//! Supports model blocking/allowlisting, max_tokens enforcement (reject or
//! clamp), message count limits, prompt character limits, temperature range
//! validation, system prompt blocking, and required field enforcement.
//!
//! ## Inspection scope
//!
//! The guard inspects JSON `POST` request bodies. The scope is not selected
//! from the client's `Content-Type` alone: a `POST` whose `Content-Type` is
//! missing, non-JSON, or a duplicated/joined value is still buffered and
//! *sniffed*, and a body that may be a JSON document to some decoder (the
//! shared [`json_sniff::may_be_json_document`] predicate, the same one
//! `ai_prompt_shield` and `ai_semantic_firewall` use: strict JSON, a
//! byte-order mark, UTF-16 / UTF-32, NUL bytes or Unicode whitespace ahead of
//! a JSON-shaped character, a leading comment, a root array or scalar) is
//! evaluated exactly like a declared JSON body, because many backends parse
//! the body as JSON regardless of the declared media type. A sniffed body the
//! strict parser then refuses is uninspectable and fails closed under
//! `fail_on_uninspectable_body` (`malformed_json`, or `non_utf8_body` for bytes
//! that are not UTF-8). A JSON body, declared or sniffed, whose `Content-Type`
//! names a `charset` other than UTF-8 is uninspectable too
//! (`unsupported_charset`): the backend may decode another document from the
//! same bytes. Forms, prose, multipart bodies and binary uploads are buffered
//! for the sniff and then left alone.
//! Bodies are screened for duplicate object members before
//! evaluation (advisory `GHSA-c78j-5w9p-cpq6`), and Anthropic Message Batches
//! bodies (`{"requests": [{"params": ...}]}`) are evaluated entry by entry.
//!
//! gRPC bodies are length-prefixed wire frames, not bare JSON documents:
//!
//! - **Native gRPC with a `+json` subtype** (`application/grpc+json`, which a
//!   `grpc_web` translation of `application/grpc-web+json` also stamps): every
//!   message is a JSON document, so the guard buffers the body and, in
//!   `on_final_request_body` over the exact backend-visible bytes, requires a
//!   complete sequence of uncompressed gRPC DATA frames and evaluates each
//!   message with the same policies as a JSON request. A body that is not
//!   such a frame sequence (a bare JSON document under the label, truncated or
//!   padded framing, a trailer flag) is refused as `malformed_grpc_frames`,
//!   and a compressed message as `compressed_grpc_message` (both under
//!   `fail_on_uninspectable_body`, gRPC `INVALID_ARGUMENT`). The final hook
//!   cannot rewrite frames, so `clamp` and `default_max_tokens` refuse a
//!   message that needs a rewrite instead of rewriting it. The whole upload is
//!   buffered before dispatch, so a bidirectional streaming `+json` call does
//!   not interleave through the guard.
//! - **Other native gRPC bodies** (`application/grpc`, `application/grpc+proto`,
//!   any other subtype): the guard does **not** eagerly buffer the full stream.
//!   Instead, the proxy inspects a bounded prefix before `before_proxy` (the
//!   first 5-byte frame header and, when valid, up to the first frame capped at
//!   [`json_sniff::NATIVE_GRPC_FIRST_FRAME_INSPECT_CAP`]):
//!   - If the body does not open with a valid native gRPC DATA frame header
//!     (flag `0x00` or `0x01`, declared length within the effective gRPC receive
//!     limit) or ends mid-frame during the prefix check, the proxy buffers it
//!     under the existing request-buffer budget and runs normal JSON inspection
//!     (bare JSON, whitespace/BOM-led JSON, and UTF-16/UTF-32 JSON are evaluated
//!     or refused under `fail_on_uninspectable_body`; non-JSON malformed framing
//!     is refused as `malformed_grpc_frames`).
//!   - If the first frame header is valid, the request streams through without
//!     full buffering and later frame headers plus EOF alignment are checked
//!     incrementally as frames pass (a malformed later frame ends the stream
//!     with a gRPC error). On frame-valid bodies, only a strict JSON-document
//!     check runs on the bounded first frame (UTF-8 after leading NULs or strict
//!     RFC 4627 UTF-16/UTF-32 decoding accepted by `serde_json`), never
//!     heuristic container checks — genuine protobuf frames pass untouched.
//!   - If no request-body byte arrives within the fixed first-byte grace
//!     ([`json_sniff::NATIVE_GRPC_PREFIX_PEEK_FIRST_BYTE_GRACE`], 200 ms),
//!     the proxy stops waiting and dispatches on the streaming path with
//!     incremental framing validation active from byte 0 so server-first
//!     bidirectional RPCs proceed without stalling; later non-framed bytes are
//!     refused with gRPC `INVALID_ARGUMENT` before being forwarded, and frames
//!     sent after the grace are validated for framing and EOF alignment only.
//!   - HTTP `Content-Encoding` on a native gRPC request fails closed as
//!     `compressed_body` under `fail_on_uninspectable_body`.
//! - **gRPC-Web bodies** (`application/grpc-web`, `application/grpc-web+json`,
//!   `application/grpc-web-text+json`, …): these are also length-prefixed (and,
//!   for the `-text` variants, base64) gRPC frames, not a bare JSON document.
//!   When `grpc_web` is configured on the route, it rewrites the content-type
//!   to the matching native gRPC label in `on_request_received`; the guard
//!   never runs the native wire-prefix peek on translated gRPC-Web requests
//!   (whose text-mode wire bytes are still base64 before
//!   `transform_request_body`) and instead checks the decoded body in
//!   `on_final_request_body`. On a proxy that has `ai_request_guard` but no
//!   `grpc_web` plugin the body is buffered and judged by its bytes like any
//!   other non-JSON label: genuine frames are left alone
//!   ([`json_sniff::is_opaque_grpc_web_framing`]), while a bare JSON body under
//!   the label is evaluated.
//!
//! ### Compressed request bodies — fail closed
//!
//! `ai_request_guard` runs reject-style policy in `before_proxy`. A co-located
//! `compression` plugin with `decompress_request: true` decodes supported
//! gzip/Brotli uploads in the shared pre-`before_proxy` normalization phase, so
//! the guard normally sees plaintext JSON there with `Content-Encoding` already
//! removed, and enforces every policy directly.
//!
//! A body that still carries a non-identity `Content-Encoding` at
//! `before_proxy` is one nothing normalized (no `compression` plugin, an
//! unsupported coding, or a path where `compression` could not claim the
//! body). The guard cannot evaluate JSON policy on those bytes, so it defers:
//! it Continues there (without enforcing policy) and re-runs inspection in
//! `on_final_request_body`, which executes *after* all
//! `transform_request_body` hooks. If the body is still compressed there, the
//! guard treats it as an **uninspectable** body and applies
//! `fail_on_uninspectable_body` — rejecting by default (reason
//! `compressed_body`). Operators who deliberately forward compressed AI
//! uploads uninspected must opt out with `fail_on_uninspectable_body: false`.
//!
//! Compressed bytes under a label that does not declare JSON say nothing about
//! the document in them. An enforcing guard claims such a body, so the shared
//! request representation gate decodes it (or refuses it when it cannot), and
//! `on_final_request_body` sniffs and evaluates the plaintext.
//!
//! This closes the otherwise trivial bypass where a caller gzips the request
//! body to skip all reject-style policy (model allow/block, token/prompt limits,
//! temperature, system-prompt blocking, required fields). To make
//! `on_final_request_body` run, the guard buffers compressed bodies too (see
//! `should_buffer_request_body`).

use async_trait::async_trait;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::{debug, error};

use super::utils::ai_message_shapes::{
    PromptSideText, body_is_request_document, for_each_gemini_content,
    for_each_request_document_mut, is_context_block, one_or_many, request_batches,
    visit_cohere_tools, visit_context_block, visit_json_strings, visit_prompt_side_texts,
    visit_rag_document,
};
use super::utils::ai_output_caps::{
    CapBackend, OUTPUT_CAP_FIELDS, OutputCap, OutputCapField, clamp_output_caps,
    largest_output_cap, output_cap_field, replace_no_limit, spelling_in_use,
};
use super::utils::ai_providers::{IntegerControl, parse_integer_control};
use super::utils::ai_request_schemas::{
    replayed_tool_lists, request_conflict, structured_members, tool_lists,
};
use super::utils::ai_response_shapes::{
    TOOL_CALL_WRAPPERS, cited_answer_parts, visit_cited_answer_sources,
};
use super::utils::body_transform::is_json_content_type;
use super::utils::json_escape::escape_json_string;
use super::utils::json_sniff;
use super::{Plugin, PluginResult, RequestContext};

/// Prefix for the per-instance metadata marker set in `before_proxy` for every
/// accepted in-scope JSON POST (and every compressed body whose inspection is
/// deferred). Its presence tells `on_final_request_body` to validate the final
/// backend-visible representation after all body transforms have run.
///
/// The full marker key is `{FINAL_INSPECTION_MARKER_PREFIX}{instance_id}` (see
/// [`AiRequestGuard::final_inspection_marker_key`]). It MUST be
/// instance-specific: multiple `ai_request_guard` instances can run on the same
/// proxy (e.g. two proxy/proxy-group configs with different policies, all on the
/// same request). With a single shared marker, the first instance's final hook
/// would consume it and later instances would silently skip their policy. The
/// marker also records the original request scope so a later header transform
/// cannot evade final validation by relabeling the body.
const FINAL_INSPECTION_MARKER_PREFIX: &str = "ai_request_guard.final_inspection.";

/// Final-inspection marker value for a JSON body `before_proxy` admitted (or a
/// declared-JSON body whose compressed inspection it deferred): the final hook
/// validates the final body as one JSON document.
const MARKER_JSON_ADMITTED: &str = "true";

/// Final-inspection marker value for a sniffed body `before_proxy` had no text
/// view to judge, because it is not valid UTF-8 or is still content-coded: the
/// final hook sniffs the exact bytes (or the plaintext the representation gate
/// decoded) and, when they may be a JSON document, holds them to the
/// declared-JSON rules (a non-UTF-8 body then fails closed as `non_utf8_body`).
const MARKER_SNIFFED_BYTES: &str = "sniffed_bytes";

/// Final-inspection marker value for a native gRPC request with a `+json`
/// subtype: the final hook frame-validates the body and evaluates each
/// message.
const MARKER_GRPC_JSON: &str = "grpc_json";

/// Final-inspection marker value for a native gRPC request without a `+json`
/// subtype (`application/grpc`, `application/grpc+proto`, …): the final hook
/// requires a complete sequence of native gRPC DATA frames that does not also
/// read as a JSON document.
const MARKER_GRPC_FRAMED: &str = "grpc_framed";

/// gRPC length-prefixed message header: one flag byte and a 4-byte big-endian
/// message length.
const GRPC_FRAME_HEADER_LEN: usize = 5;

/// Process-wide source of unique per-instance ids for the final-inspection
/// marker. Mirrors the `openapi_validator` `INSTANCE_ID_COUNTER` pattern: a
/// monotonically increasing counter assigned once at construction guarantees two
/// `ai_request_guard` instances never collide on the same marker key, regardless
/// of how they are configured. Starts at 1 so a marker key is never the bare
/// prefix.
static FINAL_INSPECTION_MARKER_COUNTER: AtomicU64 = AtomicU64::new(1);

const CONFIG_FIELDS: &[&str] = &[
    "max_tokens_limit",
    "enforce_max_tokens",
    "default_max_tokens",
    "max_choices",
    "supported_schema",
    "strict_schema",
    "allowed_models",
    "blocked_models",
    "require_model_for_model_policy",
    "require_user_field",
    "max_messages",
    "max_prompt_characters",
    "temperature_range",
    "block_system_prompts",
    "system_prompt_aliases",
    "required_metadata_fields",
    "fail_on_uninspectable_body",
];

/// Fixed-cardinality decision metadata. `action` is `reject` (a policy or
/// uninspectable-body rejection) or `modify` (a clamp and/or default-cap
/// injection rewrote the request); `reason` is the matching fixed code (see
/// `docs/plugins.md`). Neither value ever echoes request content, and neither
/// key contains a redacted substring, so both reach transaction logs intact.
const ACTION_METADATA_KEY: &str = "ai_request_guard.action";
const REASON_METADATA_KEY: &str = "ai_request_guard.reason";

/// True when `content-type` is a native gRPC media type (`application/grpc`,
/// optionally with a `+subtype`/`;param`/OWS suffix), excluding
/// `application/grpc-web` and bogus suffixes like `application/grpcfoo`.
///
/// Native gRPC bodies are length-prefixed wire frames (1-byte compression flag +
/// 4-byte big-endian length + message), NOT bare JSON documents — even when the
/// content-type is `application/grpc+json`, which `is_json_content_type` matches
/// via its `+json` suffix. Parsing that framing as plain JSON always fails, so
/// the guard must skip framed gRPC bodies rather than reject valid requests.
///
/// Delegates to the canonical, delimiter-aware
/// [`crate::proxy::backend_dispatch::is_native_grpc_content_type`] classifier so
/// this stays aligned with the H1/H2/H3 dispatch path. Allocation-free.
fn is_native_grpc_content_type(content_type: &str) -> bool {
    crate::proxy::backend_dispatch::is_native_grpc_content_type(content_type.as_bytes())
}

/// True when `content-type` is a gRPC-Web media type (`application/grpc-web`,
/// `application/grpc-web+json`, `application/grpc-web-text`,
/// `application/grpc-web-text+json`, optionally with a `;param`/OWS suffix).
///
/// gRPC-Web bodies are length-prefixed gRPC frames (and base64-encoded for the
/// `-text` variants), NOT bare JSON documents — even when the content-type ends
/// in `+json`, which `is_json_content_type` matches via its `+json` suffix.
/// Parsing that framing as plain JSON always fails. In a normal deployment the
/// `grpc_web` plugin rewrites the content-type to native `application/grpc`
/// (which `is_native_grpc_content_type` already skips) before this plugin runs.
/// Without `grpc_web`, `request_body_scope` SNIFFS such a body instead of
/// declaring it JSON: real gRPC-Web frames pass rather than being 400'd as
/// malformed JSON, and a bare JSON body under the label is evaluated.
/// Case-insensitive on the prefix; allocation-free.
fn is_grpc_web_content_type(content_type: &str) -> bool {
    const PREFIX: &[u8] = b"application/grpc-web";
    let bytes = content_type.as_bytes();
    let Some(prefix) = bytes.get(..PREFIX.len()) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case(PREFIX) {
        return false;
    }
    // Anything after the `application/grpc-web` prefix is an accepted suffix:
    // `-text`, `+json`, `-text+json`, `;charset=...`, OWS, or end-of-value.
    // `application/grpc-website` is the only realistic false positive shape, and
    // it is not a real media type, so the broad accept is safe here.
    true
}

/// True when a JSON-looking `content-type` actually carries framed gRPC or
/// gRPC-Web wire bytes rather than a bare JSON document. Such bodies are never
/// inspectable by the JSON policies and must be skipped (passed through), not
/// rejected. Allocation-free.
fn is_framed_grpc_content_type(content_type: &str) -> bool {
    is_native_grpc_content_type(content_type) || is_grpc_web_content_type(content_type)
}

/// True when a `content-encoding` header marks the request body as encoded with
/// anything other than `identity`.
///
/// Used in two phases. In `before_proxy` a non-`identity` encoding means no
/// `compression` plugin normalized the body in the pre-`before_proxy` phase, so
/// the guard must defer inspection rather than parse the compressed bytes. In
/// `on_final_request_body` the same check against the final backend headers
/// tells whether anything decoded it since: if the encoding is still present,
/// the body was never decoded and is uninspectable (fail closed).
/// Allocation-free; tolerant of comma-separated encoding lists.
fn has_non_identity_content_encoding(headers: &HashMap<String, String>) -> bool {
    headers.get("content-encoding").is_some_and(|value| {
        value
            .split(',')
            .map(|token| token.trim())
            .any(|token| !token.is_empty() && !token.eq_ignore_ascii_case("identity"))
    })
}

/// How a `POST` body is brought into the guard's scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyScope {
    /// The client declared a JSON media type: the body must be inspectable JSON.
    DeclaredJson,
    /// The declared media type is missing, non-JSON, or a joined/duplicated
    /// value. The body is buffered and evaluated when it may be a JSON
    /// document, so a backend that parses JSON regardless of `Content-Type`
    /// cannot receive an unevaluated AI request.
    Sniffed,
    /// A native gRPC label with a `+json` subtype (including a
    /// `grpc_web`-translated `+json` request): the body must be a complete
    /// sequence of uncompressed gRPC frames, and every message is evaluated as
    /// a JSON request.
    GrpcJson,
    /// Native gRPC without a `+json` subtype (`application/grpc`,
    /// `application/grpc+proto`, …): not eagerly buffered. The proxy checks a
    /// bounded prefix first — non-gRPC bodies are buffered for normal JSON
    /// inspection, while valid gRPC frame streams pass through with
    /// incremental framing validation and only a strict first-frame JSON check.
    GrpcFramed,
}

/// Classifies a `POST` body's scope from its declared `Content-Type`. The
/// client controls that header, so no label takes a body out of scope: native
/// gRPC `+json` labels buffer and evaluate every message, other native gRPC
/// labels use bounded prefix inspection and incremental framing validation
/// without full buffering, and everything else is either declared JSON or
/// sniffed.
///
/// An UNTRANSLATED gRPC-Web label is sniffed like any other non-JSON label:
/// the bytes, not the label, decide. Genuine frames (binary, or base64 in text
/// mode) are left alone, while a bare JSON body is evaluated.
fn request_body_scope(content_type: Option<&str>) -> BodyScope {
    let Some(content_type) = content_type else {
        return BodyScope::Sniffed;
    };
    if is_native_grpc_content_type(content_type) {
        // `application/grpc+json` ends in `+json`; `application/grpc` and
        // `+proto` do not.
        return if is_json_content_type(content_type) {
            BodyScope::GrpcJson
        } else {
            BodyScope::GrpcFramed
        };
    }
    if is_grpc_web_content_type(content_type) {
        return BodyScope::Sniffed;
    }
    if is_json_content_type(content_type) {
        return BodyScope::DeclaredJson;
    }
    BodyScope::Sniffed
}

/// Gemini's generation container, in both ProtoJSON spellings. ProtoJSON
/// accepts the lowerCamelCase JSON name and the original snake_case proto field
/// name for every field, so `generation_config.max_output_tokens` is exactly as
/// valid as `generationConfig.maxOutputTokens`.
const GEMINI_GENERATION_CONTAINERS: [&str; 2] = ["generationConfig", "generation_config"];
const GEMINI_MAX_OUTPUT_FIELDS: [&str; 2] = ["maxOutputTokens", "max_output_tokens"];
const GEMINI_CANDIDATE_COUNT_FIELDS: [&str; 2] = ["candidateCount", "candidate_count"];

/// Completion-count multipliers bounded by `max_choices`: OpenAI `n` /
/// `best_of`, Cohere `num_generations`, Gemini `candidateCount`, and TGI
/// `parameters.best_of`. `max_tokens_limit` bounds tokens per completion, so
/// these are what bound the number of completions generated per request.
const TOP_LEVEL_CHOICE_FIELDS: &[&str] = &["n", "best_of", "num_generations"];
const NESTED_CHOICE_FIELDS: &[(&str, &str, &str)] = &[
    (
        "generationConfig",
        "candidateCount",
        "generationConfig.candidateCount",
    ),
    (
        "generationConfig",
        "candidate_count",
        "generationConfig.candidate_count",
    ),
    (
        "generation_config",
        "candidateCount",
        "generation_config.candidateCount",
    ),
    (
        "generation_config",
        "candidate_count",
        "generation_config.candidate_count",
    ),
    ("parameters", "best_of", "parameters.best_of"),
];

fn is_valid_integer_control(value: Option<&Value>) -> bool {
    matches!(parse_integer_control(value), IntegerControl::Value(_))
}

/// Present and not JSON `null`.
fn is_present_value(value: Option<&Value>) -> bool {
    value.is_some_and(|value| !value.is_null())
}

/// The largest value across every listed control location. `Err(label)` names
/// the first present location whose value is not a valid integer control.
fn max_integer_control(
    json: &Value,
    top_level: &[&'static str],
    nested: &[(&'static str, &'static str, &'static str)],
) -> Result<Option<u64>, &'static str> {
    let top = top_level.iter().map(|field| (*field, json.get(*field)));
    let nested = nested.iter().map(|(container, field, label)| {
        (
            *label,
            json.get(*container)
                .and_then(|container| container.get(*field)),
        )
    });
    let mut requested: Option<u64> = None;
    for (label, value) in top.chain(nested) {
        match parse_integer_control(value) {
            IntegerControl::Absent => {}
            IntegerControl::Value(value) => {
                requested = Some(requested.map_or(value, |current| current.max(value)));
            }
            IntegerControl::Invalid => return Err(label),
        }
    }
    Ok(requested)
}

/// Gemini ProtoJSON fields that are spelled more than once. ProtoJSON maps both
/// spellings onto one proto field, so a body that carries both is ambiguous: the
/// guard cannot know which one the backend applies, and it fails closed.
///
/// Presence is key existence, deliberately including JSON `null`: a ProtoJSON
/// parser that applies the spellings in order clears the field on a trailing
/// `null` (`{"maxOutputTokens": 128, "max_output_tokens": null}`), so a null
/// alias would silently remove the cap the guard evaluated or required. A
/// single `null` spelling on its own is not ambiguous and stays eligible for
/// ordinary default replacement.
fn gemini_spelling_conflict(json: &Value) -> Option<&'static str> {
    if GEMINI_GENERATION_CONTAINERS
        .iter()
        .all(|container| json.get(*container).is_some())
    {
        return Some("generationConfig / generation_config");
    }
    for container in GEMINI_GENERATION_CONTAINERS {
        let Some(config) = json.get(container) else {
            continue;
        };
        if GEMINI_MAX_OUTPUT_FIELDS
            .iter()
            .all(|field| config.get(*field).is_some())
        {
            return Some("maxOutputTokens / max_output_tokens");
        }
        if GEMINI_CANDIDATE_COUNT_FIELDS
            .iter()
            .all(|field| config.get(*field).is_some())
        {
            return Some("candidateCount / candidate_count");
        }
    }
    None
}

const BUILTIN_SYSTEM_PROMPT_ROLES: &[&str] = &["system", "developer"];

const BUILTIN_SYSTEM_PROMPT_FIELDS: &[&str] = &[
    "instructions",
    "system",
    "systemInstruction",
    "system_instruction",
    "developer",
    "preamble",
];

const TOP_LEVEL_PROMPT_FIELDS: &[&str] = &[
    "prompt",
    "input",
    // TGI / HuggingFace text-generation carries its prompt in the plural
    // `inputs` field. Strict-auto admits these bodies via
    // `looks_like_legacy_completions`, so the prompt-character cap must count
    // them too — otherwise `{"inputs": "<huge prompt>"}` bypasses the limit.
    "inputs",
    // Amazon Titan text-generation carries its prompt in top-level `inputText`
    // (alongside `textGenerationConfig`). Strict-auto admits these bodies via
    // `looks_like_legacy_completions`, so the prompt-character cap must count
    // `inputText` too — otherwise `{"inputText": "<huge prompt>"}` bypasses it.
    "inputText",
    "instructions",
    "system",
    "systemInstruction",
    "system_instruction",
    "message",
    "preamble",
    "context",
];

/// Action to take when max_tokens exceeds the limit.
#[derive(Debug, Clone, PartialEq, Eq)]
enum MaxTokensAction {
    Reject,
    Clamp,
}

/// Request schema family the guard should accept when strict schema checking is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SupportedSchema {
    ChatCompletions,
    Responses,
    ProviderNative,
    /// Operator-bound Amazon Bedrock Converse dialect. Unlike the broad
    /// `ProviderNative` family, it tells default-cap injection that the backend
    /// is Converse, so a body without `inferenceConfig` still receives
    /// `inferenceConfig.maxTokens` (and never an unsupported top-level cap).
    BedrockConverse,
    /// Operator-bound Ollama dialect. Like `BedrockConverse` it tells the guard
    /// which fields the backend reads, whatever the request looks like:
    /// `options.num_predict` on the native API (`/api/chat`, `/api/generate`)
    /// and the top-level cap on the OpenAI-compatible one. It also says that a
    /// zero in either of them means "no limit".
    Ollama,
    Auto,
}

/// What the request path tells the guard about the request.
struct RequestRoute {
    /// The path selects a model (see [`path_model_candidates`]); `false` when no
    /// model policy is configured.
    has_model: bool,
    /// What the model policy says about it, for every entry of a batch.
    model_verdict: Result<(), PolicyRejection>,
    /// The path is an Ollama native generation endpoint.
    ollama: bool,
}

pub struct AiRequestGuard {
    max_tokens_limit: Option<u64>,
    enforce_max_tokens: MaxTokensAction,
    default_max_tokens: Option<u64>,
    max_choices: Option<u64>,
    supported_schema: SupportedSchema,
    strict_schema: bool,
    allowed_models: HashSet<String>,
    blocked_models: HashSet<String>,
    require_model_for_model_policy: bool,
    require_user_field: bool,
    max_messages: Option<u64>,
    max_prompt_characters: Option<u64>,
    temperature_range: Option<(f64, f64)>,
    block_system_prompts: bool,
    system_prompt_aliases: HashSet<String>,
    required_metadata_fields: Vec<String>,
    fail_on_uninspectable_body: bool,
    /// True when the plugin needs to modify the request body (clamp or inject defaults).
    needs_body_transform: bool,
    /// True when any configured policy needs the request body to be inspected.
    requires_request_body: bool,
    /// Monotonic per-instance id for private request-state witness entries.
    instance_id: u64,
    /// Instance-specific metadata key recording that the request entered the
    /// guard's JSON POST scope. The final-body hook consumes it after validating
    /// the backend-visible representation.
    final_inspection_marker: String,
}

impl AiRequestGuard {
    pub fn new(config: &Value) -> Result<Self, String> {
        let Some(config_object) = config.as_object() else {
            return Err("ai_request_guard: config must be an object".to_string());
        };

        crate::util::unknown_keys::reject_unknown_keys(
            config_object,
            "config",
            CONFIG_FIELDS,
            "ai_request_guard: `config`: ",
        )?;

        let max_tokens_limit = optional_u64(config, "max_tokens_limit")?;
        let enforce_max_tokens = match optional_string(config, "enforce_max_tokens")?
            .unwrap_or("reject")
        {
            "reject" => MaxTokensAction::Reject,
            "clamp" => MaxTokensAction::Clamp,
            other => {
                return Err(format!(
                    "ai_request_guard: `enforce_max_tokens` must be one of `reject` or `clamp`, got: {other:?}"
                ));
            }
        };
        let default_max_tokens = optional_u64(config, "default_max_tokens")?;
        let max_choices = optional_u64(config, "max_choices")?;
        let supported_schema = match optional_string(config, "supported_schema")?.unwrap_or("auto")
        {
            "chat_completions" => SupportedSchema::ChatCompletions,
            "responses" => SupportedSchema::Responses,
            "provider_native" => SupportedSchema::ProviderNative,
            "bedrock_converse" => SupportedSchema::BedrockConverse,
            "ollama" => SupportedSchema::Ollama,
            "auto" => SupportedSchema::Auto,
            other => {
                return Err(format!(
                    "ai_request_guard: `supported_schema` must be one of `chat_completions`, `responses`, `provider_native`, `bedrock_converse`, `ollama`, or `auto`, got: {other:?}"
                ));
            }
        };
        let strict_schema = optional_bool(config, "strict_schema")?.unwrap_or(false);

        // Reject a contradictory cost-control config: the injected default must
        // not exceed the configured cap. `default_max_tokens` is injected when a
        // request omits all token fields and is never clamped, so a default
        // above `max_tokens_limit` would make the gateway itself emit a
        // `max_tokens` value that violates the operator's own limit. Fail fast
        // at construction, consistent with the temperature_range validation.
        if let (Some(default), Some(limit)) = (default_max_tokens, max_tokens_limit)
            && default > limit
        {
            return Err(format!(
                "ai_request_guard: `default_max_tokens` (\"{default}\") must be <= `max_tokens_limit` (\"{limit}\")"
            ));
        }

        let allowed_models = optional_lowercase_set(config, "allowed_models")?.unwrap_or_default();
        let blocked_models = optional_lowercase_set(config, "blocked_models")?.unwrap_or_default();
        let require_model_for_model_policy =
            optional_bool(config, "require_model_for_model_policy")?.unwrap_or(true);

        let require_user_field = optional_bool(config, "require_user_field")?.unwrap_or(false);
        let max_messages = optional_u64(config, "max_messages")?;
        let max_prompt_characters = optional_u64(config, "max_prompt_characters")?;

        // Parse temperature_range with strict validation. A misconfigured
        // `[max, min]` or `[NaN, x]` would silently reject every request or
        // silently accept all of them (NaN comparisons always return false),
        // so reject these inputs at construction time rather than producing
        // a plugin that looks active but behaves incorrectly.
        let temperature_range = if let Some(arr) = config.get("temperature_range") {
            let Some(arr) = arr.as_array() else {
                return Err(
                    "ai_request_guard: `temperature_range` must be an array of two numbers"
                        .to_string(),
                );
            };
            if arr.len() != 2 {
                return Err(format!(
                    "ai_request_guard: `temperature_range` must have exactly 2 elements, got {}",
                    arr.len()
                ));
            }
            let Some(min) = arr[0].as_f64() else {
                return Err("ai_request_guard: `temperature_range[0]` must be a number".to_string());
            };
            let Some(max) = arr[1].as_f64() else {
                return Err("ai_request_guard: `temperature_range[1]` must be a number".to_string());
            };
            if !min.is_finite() || !max.is_finite() {
                return Err(format!(
                    "ai_request_guard: `temperature_range` bounds must be finite, got [\"{min}\", \"{max}\"]"
                ));
            }
            if min > max {
                return Err(format!(
                    "ai_request_guard: `temperature_range` min must be <= max, got [\"{min}\", \"{max}\"]"
                ));
            }
            Some((min, max))
        } else {
            None
        };

        let block_system_prompts = optional_bool(config, "block_system_prompts")?.unwrap_or(false);
        let system_prompt_aliases =
            optional_lowercase_set(config, "system_prompt_aliases")?.unwrap_or_default();

        let required_metadata_fields =
            optional_string_vec(config, "required_metadata_fields")?.unwrap_or_default();
        let fail_on_uninspectable_body =
            optional_bool(config, "fail_on_uninspectable_body")?.unwrap_or(true);

        let needs_body_transform = (max_tokens_limit.is_some()
            && enforce_max_tokens == MaxTokensAction::Clamp)
            || default_max_tokens.is_some();
        let requires_request_body = needs_body_transform
            || max_tokens_limit.is_some()
            || max_choices.is_some()
            || !allowed_models.is_empty()
            || !blocked_models.is_empty()
            || require_user_field
            || max_messages.is_some()
            || max_prompt_characters.is_some()
            || temperature_range.is_some()
            || block_system_prompts
            || strict_schema
            || !required_metadata_fields.is_empty();

        // Reject configs that would make the plugin a no-op: at least one
        // policy must be configured for the plugin to do anything useful.
        if !requires_request_body {
            return Err("ai_request_guard: at least one policy must be configured \
                 (max_tokens_limit, default_max_tokens, max_choices, allowed_models, blocked_models, \
                 require_user_field, max_messages, max_prompt_characters, \
                 temperature_range, block_system_prompts, strict_schema, or \
                 required_metadata_fields)"
                .to_string());
        }

        // Assign a unique per-instance final-inspection marker so multiple guard
        // instances on the same proxy cannot consume each other's scope marker.
        let instance_id = FINAL_INSPECTION_MARKER_COUNTER.fetch_add(1, Ordering::Relaxed);
        let final_inspection_marker = format!("{FINAL_INSPECTION_MARKER_PREFIX}{instance_id}");

        Ok(Self {
            max_tokens_limit,
            enforce_max_tokens,
            default_max_tokens,
            max_choices,
            supported_schema,
            strict_schema,
            allowed_models,
            blocked_models,
            require_model_for_model_policy,
            require_user_field,
            max_messages,
            max_prompt_characters,
            temperature_range,
            block_system_prompts,
            system_prompt_aliases,
            required_metadata_fields,
            fail_on_uninspectable_body,
            needs_body_transform,
            requires_request_body,
            instance_id,
            final_inspection_marker,
        })
    }

    /// The instance-specific metadata key this guard uses to carry the original
    /// JSON POST scope into `on_final_request_body`. Exposed so tests can observe
    /// or simulate the final inspection for this exact instance; two instances
    /// always return distinct keys.
    ///
    /// Only the external test crate (`tests/unit/plugins/ai_request_guard_tests.rs`)
    /// calls this — production code reads `self.final_inspection_marker`
    /// directly in `before_proxy` / `on_final_request_body`.
    pub fn final_inspection_marker_key(&self) -> &str {
        &self.final_inspection_marker
    }

    /// Validate the request body JSON. A Message Batches envelope is validated
    /// entry by entry (each `params` object is a complete request); every other
    /// body is validated as one request.
    fn validate(&self, json: &Value, route: &RequestRoute) -> Result<(), PolicyRejection> {
        check_request_documents(json, |request| self.validate_request(request, route))
    }

    /// True when any configured policy reads generation controls, so Gemini
    /// ProtoJSON double spellings must be refused as ambiguous.
    fn inspects_generation_controls(&self) -> bool {
        self.max_tokens_limit.is_some()
            || self.default_max_tokens.is_some()
            || self.max_choices.is_some()
            || self.temperature_range.is_some()
    }

    fn has_model_policy(&self) -> bool {
        !self.allowed_models.is_empty() || !self.blocked_models.is_empty()
    }

    fn request_route(&self, path: &str) -> RequestRoute {
        let models = if self.has_model_policy() {
            path_model_candidates(path)
        } else {
            Vec::new()
        };
        RequestRoute {
            has_model: !models.is_empty(),
            model_verdict: models
                .iter()
                .try_for_each(|model| self.check_model_name(model)),
            ollama: is_ollama_generation_path(path),
        }
    }

    fn check_model_name(&self, model: &str) -> Result<(), PolicyRejection> {
        let model_lower = model.to_lowercase();

        if !self.blocked_models.is_empty() && self.blocked_models.contains(model_lower.as_str()) {
            return Err(PolicyRejection::new(
                "model_blocked",
                "Model not allowed",
                format!(
                    "Model '{}' is blocked by gateway policy",
                    escape_json_string(model)
                ),
            ));
        }

        if !self.allowed_models.is_empty() && !self.allowed_models.contains(model_lower.as_str()) {
            return Err(PolicyRejection::new(
                "model_not_allowed",
                "Model not allowed",
                format!(
                    "Model '{}' is not in the allowed models list",
                    escape_json_string(model)
                ),
            ));
        }
        Ok(())
    }

    /// Validate one request document (the whole body, or one batch entry's
    /// `params`).
    fn validate_request(&self, json: &Value, route: &RequestRoute) -> Result<(), PolicyRejection> {
        // Optional schema admission. In non-strict mode, the guard still applies
        // every configured policy to any fields it recognizes, preserving the
        // historical pass-through behavior for unusual provider payloads.
        if self.strict_schema && !schema_matches(json, self.supported_schema) {
            return Err(PolicyRejection::new(
                "unsupported_schema",
                "Unsupported AI request schema",
                schema_rejection_details(self.supported_schema),
            ));
        }

        if self.inspects_generation_controls()
            && let Some(conflict) = gemini_spelling_conflict(json)
        {
            return Err(PolicyRejection::new(
                "conflicting_fields",
                "Conflicting field spellings",
                format!("'{conflict}' are both present; send a single spelling"),
            ));
        }

        // Model blocking/allowlisting. A model the request path selects
        // (Gemini/Vertex `models/{model}:generateContent`, Bedrock
        // `model/{modelId}/converse`, Azure `openai/deployments/{deployment}`)
        // is checked as well as the body `model`: both must satisfy policy, and
        // a path model satisfies the "model must be present" requirement for
        // bodies that legitimately omit `model`.
        if self.has_model_policy() {
            route.model_verdict.clone()?;
            match json.get("model") {
                Some(Value::String(model)) => {
                    // A present-but-empty/whitespace string is supplied but
                    // unusable — same shape as a non-string value below, so it
                    // shares the "present but invalid" title rather than the
                    // "genuinely absent" one. The opt-out
                    // (`require_model_for_model_policy: false`) only tolerates a
                    // *genuinely absent* model; a present-but-invalid value is
                    // still rejected so the allowlist/blocklist can't be bypassed
                    // by sending a malformed `model`.
                    if model.trim().is_empty() {
                        return Err(model_field_rejection(
                            "invalid_model",
                            INVALID_MODEL_FIELD_TITLE,
                        ));
                    }
                    self.check_model_name(model)?;
                }
                // Present but wrong-typed (number/bool/array/object/null):
                // the field exists, so report it as invalid rather than
                // missing, sharing the title with the empty-string arm above.
                // This rejects regardless of `require_model_for_model_policy` —
                // the opt-out only relaxes the *missing-field* case, never a
                // present-but-malformed value that would otherwise skip the
                // allowlist/blocklist.
                Some(_) => {
                    return Err(model_field_rejection(
                        "invalid_model",
                        INVALID_MODEL_FIELD_TITLE,
                    ));
                }
                None if !route.has_model && self.require_model_for_model_policy => {
                    return Err(model_field_rejection(
                        "missing_model",
                        MISSING_MODEL_FIELD_TITLE,
                    ));
                }
                None => {}
            }
        }

        // Output-token caps. A present cap the guard cannot read fails closed in
        // both reject and clamp modes (and under `default_max_tokens`), so a
        // spelling the backend honors can never be mistaken for "no cap
        // requested". A number the backend reads as "no limit" is above every
        // limit. Over-limit clamping is handled in the transform pass.
        if self.max_tokens_limit.is_some() || self.default_max_tokens.is_some() {
            let backend = cap_backend(json, self.supported_schema, route);
            let requested = largest_output_cap(json, backend).map_err(|field| {
                PolicyRejection::new(
                    "invalid_max_tokens",
                    "Invalid max_tokens field",
                    format!("'{field}' must be a non-negative integer"),
                )
            })?;
            if self.enforce_max_tokens == MaxTokensAction::Reject
                && let Some(limit) = self.max_tokens_limit
                && requested.exceeds(limit)
            {
                return Err(PolicyRejection::new(
                    "max_tokens_exceeded",
                    "max_tokens exceeds limit",
                    format!("Requested {requested} tokens, maximum allowed is {limit}"),
                ));
            }
        }

        // Completion-count multipliers (`n`, `best_of`, ...).
        if let Some(max_choices) = self.max_choices {
            let requested =
                max_integer_control(json, TOP_LEVEL_CHOICE_FIELDS, NESTED_CHOICE_FIELDS).map_err(
                    |field| {
                        PolicyRejection::new(
                            "invalid_choice_count",
                            "Invalid completion count field",
                            format!("'{field}' must be a non-negative integer"),
                        )
                    },
                )?;
            // Every request that generates output asks for at least one
            // completion: an omitted count is the provider default of one, and
            // an explicit `0` is not a valid "no output" request (providers
            // refuse or treat it as one). Counting both as one makes
            // `max_choices: 0` refuse every request rather than admit an
            // implicit single completion.
            let requested = requested.unwrap_or(1).max(1);
            if requested > max_choices {
                return Err(PolicyRejection::new(
                    "max_choices_exceeded",
                    "Too many completions requested",
                    format!(
                        "Request asks for {requested} completions, maximum allowed is {max_choices}"
                    ),
                ));
            }
        }

        // Message count
        if let Some(max_msgs) = self.max_messages {
            let count = count_message_entries(json);
            if count > max_msgs {
                return Err(PolicyRejection::new(
                    "too_many_messages",
                    "Too many messages",
                    format!(
                        "Request contains {} messages, maximum allowed is {}",
                        count, max_msgs
                    ),
                ));
            }
        }

        // Prompt character limit
        if let Some(max_chars) = self.max_prompt_characters {
            let total_chars = count_prompt_characters(json);
            if total_chars > max_chars {
                return Err(PolicyRejection::new(
                    "prompt_too_long",
                    "Prompt too long",
                    format!(
                        "Total prompt length is {} characters, maximum allowed is {}",
                        total_chars, max_chars
                    ),
                ));
            }
        }

        // Temperature range. Validate every supported alias rather than stopping
        // at the top level: Gemini and Bedrock place this setting in their native
        // generation containers. Present-but-numeric-invalid values and
        // conflicting aliases fail closed so a backend cannot select a value the
        // guard did not actually evaluate.
        if let Some((min_temp, max_temp)) = self.temperature_range {
            let mut observed: Option<(&'static str, f64)> = None;
            for (field, value) in [
                ("temperature", json.get("temperature")),
                (
                    "generationConfig.temperature",
                    json.get("generationConfig")
                        .and_then(|container| container.get("temperature")),
                ),
                (
                    "generation_config.temperature",
                    json.get("generation_config")
                        .and_then(|container| container.get("temperature")),
                ),
                (
                    "inferenceConfig.temperature",
                    json.get("inferenceConfig")
                        .and_then(|container| container.get("temperature")),
                ),
                (
                    "textGenerationConfig.temperature",
                    json.get("textGenerationConfig")
                        .and_then(|container| container.get("temperature")),
                ),
                (
                    "parameters.temperature",
                    json.get("parameters")
                        .and_then(|container| container.get("temperature")),
                ),
                (
                    "options.temperature",
                    json.get("options")
                        .and_then(|container| container.get("temperature")),
                ),
            ] {
                let Some(value) = value else {
                    continue;
                };
                let Some(temp) = value.as_f64().filter(|value| value.is_finite()) else {
                    return Err(PolicyRejection::new(
                        "invalid_temperature",
                        "Invalid temperature",
                        format!("'{field}' must be a finite number"),
                    ));
                };
                if let Some((previous_field, previous)) = observed
                    && previous != temp
                {
                    return Err(PolicyRejection::new(
                        "conflicting_temperature",
                        "Conflicting temperature fields",
                        format!(
                            "'{previous_field}' and '{field}' specify different temperature values"
                        ),
                    ));
                }
                observed = Some((field, temp));
                if temp < min_temp || temp > max_temp {
                    return Err(PolicyRejection::new(
                        "temperature_out_of_range",
                        "Temperature out of range",
                        format!(
                            "Temperature {temp} in '{field}' is outside allowed range [{min_temp}, {max_temp}]"
                        ),
                    ));
                }
            }
        }

        // System prompt blocking
        if self.block_system_prompts && contains_system_prompt(json, &self.system_prompt_aliases) {
            return Err(PolicyRejection::new(
                "system_prompt",
                "System prompts not allowed",
                "Requests with system, developer, instructions, aliased system-prompt fields, or Azure 'On Your Data' data_sources[].parameters.role_information are blocked by gateway policy",
            ));
        }

        // Require user field: a usable audit identity, so a present-but-null or
        // blank `user` cannot satisfy the requirement.
        if self.require_user_field
            && !matches!(json.get("user"), Some(Value::String(user)) if !user.trim().is_empty())
        {
            return Err(PolicyRejection::new(
                "missing_user",
                "Missing required field",
                "The 'user' field must be a non-empty string for audit trail purposes",
            ));
        }

        // Required metadata fields: present, not `null`, and not a blank string.
        for field in &self.required_metadata_fields {
            if !is_supplied_metadata_value(json.get(field.as_str())) {
                return Err(PolicyRejection::new(
                    "missing_metadata_field",
                    "Missing required field",
                    format!(
                        "Required field '{}' is missing, null, or empty in the request",
                        escape_json_string(field)
                    ),
                ));
            }
        }

        Ok(())
    }

    /// Validate the final backend-visible representation. Clamp/default policy
    /// normally mutates the body before this phase, but a later body transformer
    /// can overwrite or remove those caps. The final hook cannot replace bytes,
    /// so it fails closed if the final representation would require another
    /// clamp or default injection.
    fn validate_final_body(
        &self,
        json: &Value,
        route: &RequestRoute,
    ) -> Result<(), PolicyRejection> {
        self.validate(json, route)?;
        check_request_documents(json, |request| self.validate_final_caps(request, route))
    }

    fn validate_final_caps(
        &self,
        json: &Value,
        route: &RequestRoute,
    ) -> Result<(), PolicyRejection> {
        if self.enforce_max_tokens == MaxTokensAction::Clamp
            && let Some(limit) = self.max_tokens_limit
            && let Ok(requested) =
                largest_output_cap(json, cap_backend(json, self.supported_schema, route))
            && requested.exceeds(limit)
        {
            return Err(PolicyRejection::new(
                "max_tokens_exceeded",
                "max_tokens exceeds limit after request transforms",
                format!("Final request asks for {requested} tokens, maximum allowed is {limit}"),
            ));
        }

        if self.default_max_tokens.is_some()
            && !has_required_default_token_cap(json, self.supported_schema, route)
        {
            return Err(PolicyRejection::new(
                "missing_max_tokens",
                "Missing output token cap after request transforms",
                "A later request-body transform removed the output token cap required by gateway policy",
            ));
        }

        Ok(())
    }

    /// Apply clamp and default-cap injection to every request document,
    /// reporting which of the two changed anything.
    fn apply_token_mutations(&self, json: &mut Value, route: &RequestRoute) -> TokenMutation {
        let mut mutation = TokenMutation::default();
        for_each_request_document_mut(json, &mut |request| {
            if let Some(limit) = self.max_tokens_limit
                && self.enforce_max_tokens == MaxTokensAction::Clamp
            {
                let backend = cap_backend(request, self.supported_schema, route);
                mutation.clamped |= clamp_output_caps(request, limit, backend);
            }
            if let Some(default) = self.default_max_tokens {
                mutation.injected |=
                    inject_default_max_tokens(request, default, self.supported_schema, route);
            }
        });
        mutation
    }

    fn transform_scoped_json_body(&self, ctx: &mut RequestContext, body: &[u8]) -> Option<Vec<u8>> {
        let mut json: Value = serde_json::from_slice(body).ok()?;
        let route = self.request_route(&ctx.path);
        let mutation = self.apply_token_mutations(&mut json, &route);
        if !mutation.modified() {
            return None;
        }
        let transformed = serde_json::to_vec(&json).ok()?;
        record_token_mutation(ctx, mutation);
        Some(transformed)
    }

    /// Final-body inspection of a native gRPC request with a `+json` subtype.
    ///
    /// The body must be EXACTLY a sequence of complete, uncompressed gRPC DATA
    /// frames (flag `0x00`, a 4-byte big-endian length, that many message
    /// bytes, nothing left over). Each message is then one JSON request,
    /// screened for duplicate members, strictly parsed, and held to the same
    /// policies as the final body of a JSON request
    /// ([`Self::validate_final_body`]); this hook cannot rewrite frames, so a
    /// message that `clamp` or `default_max_tokens` would have to rewrite is
    /// refused instead. Anything else is uninspectable under
    /// `fail_on_uninspectable_body`: a body that is not such a frame sequence
    /// (a bare JSON document under the label, truncated or padded framing, a
    /// trailer or unknown flag) is `malformed_grpc_frames`, a compressed
    /// message is `compressed_grpc_message`, and a message that is not strict
    /// JSON is `malformed_json`. An empty body carries no message and passes.
    fn inspect_final_grpc_json_body(
        &self,
        ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        if has_non_identity_content_encoding(headers) {
            return self.handle_uninspectable_body(ctx, "compressed_body", 400, || {
                "gRPC request body is still compressed after request transforms and cannot be inspected"
                    .to_string()
            });
        }
        if !body.is_empty()
            && json_sniff::declares_unreadable_charset(
                headers.get("content-type").map(String::as_str),
            )
        {
            return self.handle_unsupported_charset(ctx);
        }
        let route = self.request_route(&ctx.path);
        let mut rest = body;
        while !rest.is_empty() {
            let Some((header, after_header)) = rest.split_at_checked(GRPC_FRAME_HEADER_LEN) else {
                return self.handle_uninspectable_body(ctx, "malformed_grpc_frames", 400, || {
                    "gRPC request body ends inside a frame header".to_string()
                });
            };
            let declared_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
            let message_len = usize::try_from(declared_len).unwrap_or(usize::MAX);
            let Some((message, after_message)) = after_header.split_at_checked(message_len) else {
                return self.handle_uninspectable_body(ctx, "malformed_grpc_frames", 400, || {
                    "gRPC request frame declares more bytes than the body carries".to_string()
                });
            };
            rest = after_message;
            // The frame boundaries are known from here on, so a message this
            // hook cannot read is uninspectable on its own: under
            // `fail_on_uninspectable_body: false` it is recorded and skipped,
            // and the messages after it are still evaluated.
            let uninspectable = match header[0] {
                0x00 => self.inspect_grpc_json_message(ctx, message, &route),
                0x01 => Some(self.handle_uninspectable_body(
                    ctx,
                    "compressed_grpc_message",
                    400,
                    || "Compressed gRPC request message cannot be inspected".to_string(),
                )),
                _ => {
                    return self.handle_uninspectable_body(ctx, "malformed_grpc_frames", 400, || {
                        "gRPC request frame carries a flag other than an uncompressed or compressed message"
                            .to_string()
                    });
                }
            };
            match uninspectable {
                None | Some(PluginResult::Continue) => {}
                Some(result) => return result,
            }
        }
        PluginResult::Continue
    }

    /// Evaluate one uncompressed native gRPC `+json` message: `None` when it
    /// passes the policies, otherwise the uninspectable-body or policy
    /// decision for it.
    fn inspect_grpc_json_message(
        &self,
        ctx: &mut RequestContext,
        message: &[u8],
        route: &RequestRoute,
    ) -> Option<PluginResult> {
        if let Some(reason) = crate::util::json_dup_keys::slice_ambiguity(message) {
            return Some(
                self.handle_uninspectable_body(ctx, "ambiguous_json", 400, || reason.to_string()),
            );
        }
        let json: Value = match serde_json::from_slice(message) {
            Ok(json) => json,
            Err(err) => {
                return Some(
                    self.handle_uninspectable_body(ctx, "malformed_json", 400, || {
                        format!("Malformed JSON gRPC request message cannot be inspected: {err}")
                    }),
                );
            }
        };
        if let Some(reason) = request_conflict(&json) {
            return Some(
                self.handle_uninspectable_body(ctx, "ambiguous_json", 400, || reason.to_string()),
            );
        }
        self.validate_final_body(&json, route)
            .err()
            .map(|rejection| policy_reject(ctx, rejection, "final_request_body"))
    }

    /// Final-body inspection of a native gRPC request without a `+json` subtype
    /// (`application/grpc`, `application/grpc+proto`, …) when a buffered body
    /// reaches `on_final_request_body`.
    ///
    /// - Valid complete native gRPC DATA frames (flag `0x00` or `0x01`; empty
    ///   body also passes): apply ONLY the strict JSON-document check on the
    ///   bounded first frame (never heuristic unquoted-name or first-entry
    ///   checks, so genuine protobuf frames pass untouched).
    /// - Not a valid gRPC frame sequence: if the body may be a JSON document,
    ///   run normal JSON inspection (policy evaluation or fail-closed
    ///   uninspectable refusal); otherwise refuse as `malformed_grpc_frames`.
    fn inspect_final_grpc_framed_body(
        &self,
        ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        if has_non_identity_content_encoding(headers) {
            return self.handle_uninspectable_body(ctx, "compressed_body", 400, || {
                "gRPC request body is still compressed after request transforms and cannot be inspected"
                    .to_string()
            });
        }
        if body.is_empty() {
            return PluginResult::Continue;
        }
        if super::grpc_web::bytes_are_complete_grpc_frames(
            body,
            super::grpc_web::GrpcFramingRepresentation::Native,
        ) {
            if let Some(header) = body.get(..GRPC_FRAME_HEADER_LEN) {
                let first_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
                let first_frame_end = GRPC_FRAME_HEADER_LEN.saturating_add(first_len as usize);
                if first_frame_end <= json_sniff::NATIVE_GRPC_FIRST_FRAME_INSPECT_CAP
                    && let Some(first_frame) = body.get(..first_frame_end)
                    && let Some(is_utf8) =
                        json_sniff::strict_framed_prefix_is_json_document(first_frame)
                {
                    let (reason, detail) = if is_utf8 {
                        (
                            "malformed_json",
                            "gRPC request body is a JSON document and cannot be inspected",
                        )
                    } else {
                        (
                            "non_utf8_body",
                            "gRPC request body is a non-UTF-8 JSON document and cannot be inspected",
                        )
                    };
                    return self.handle_uninspectable_body(ctx, reason, 400, || detail.to_string());
                }
            }
            return PluginResult::Continue;
        }
        if json_sniff::may_be_json_document(body) {
            if json_sniff::declares_unreadable_charset(
                headers.get("content-type").map(String::as_str),
            ) {
                return self.handle_unsupported_charset(ctx);
            }
            if let Some(reason) = ctx.json_scan_memo.ambiguity(body) {
                return self
                    .handle_uninspectable_body(ctx, "ambiguous_json", 400, || reason.to_string());
            }
            let json: Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(_) if std::str::from_utf8(body).is_err() => {
                    return self.handle_uninspectable_body(ctx, "non_utf8_body", 400, || {
                        "Request body may be a JSON document but is not valid UTF-8".to_string()
                    });
                }
                Err(err) => {
                    return self.handle_uninspectable_body(ctx, "malformed_json", 400, || {
                        format!("Malformed JSON request body cannot be inspected: {err}")
                    });
                }
            };
            if let Some(reason) = request_conflict(&json) {
                return self
                    .handle_uninspectable_body(ctx, "ambiguous_json", 400, || reason.to_string());
            }
            let route = self.request_route(&ctx.path);
            if let Err(rejection) = self.validate_final_body(&json, &route) {
                return policy_reject(ctx, rejection, "final_request_body");
            }
            return PluginResult::Continue;
        }
        self.handle_uninspectable_body(ctx, "malformed_grpc_frames", 400, || {
            "gRPC request body is not a complete sequence of gRPC frames".to_string()
        })
    }

    /// Uninspectable-body decision for a JSON body whose `Content-Type`
    /// declares a charset other than UTF-8.
    fn handle_unsupported_charset(&self, ctx: &mut RequestContext) -> PluginResult {
        self.handle_uninspectable_body(ctx, "unsupported_charset", 400, || {
            "Request body declares a charset other than UTF-8 and cannot be inspected".to_string()
        })
    }

    fn handle_uninspectable_body(
        &self,
        ctx: &mut RequestContext,
        reason: &'static str,
        status_code: u16,
        // Lazy so a per-request `format!` (e.g. the serde parse error on the
        // `malformed_json` path) is only built when a log line that consumes it
        // actually fires. The detail is for logs only — never returned to the
        // client (see `client_details` below) — so on a busy AI proxy a client
        // looping malformed JSON does not pay an allocation per request when the
        // relevant level is disabled. Honors this module's log-flood / cost
        // amplification rationale.
        details: impl FnOnce() -> String,
    ) -> PluginResult {
        let action = if self.fail_on_uninspectable_body {
            "reject"
        } else {
            "allow"
        };
        ctx.metadata.insert(
            "ai_request_guard.uninspectable_body".to_string(),
            "true".to_string(),
        );
        ctx.metadata.insert(
            "ai_request_guard.uninspectable_body_reason".to_string(),
            reason.to_string(),
        );
        ctx.metadata.insert(
            "ai_request_guard.uninspectable_body_action".to_string(),
            action.to_string(),
        );

        // `missing_buffered_body` is an internal plugin-runner inconsistency
        // (the body should always have been buffered before this hook), not a
        // client-controllable input. Always surface it at `error!` so a real
        // plumbing regression cannot hide — even when compatibility mode lets
        // the request pass through. All other reasons are attacker-influenceable
        // 400s, so they log at `debug!` to avoid a log-flood / cost amplification
        // vector.
        let is_internal_inconsistency = reason == "missing_buffered_body";

        // Materialize the detail string at most once, and only when a log line
        // will actually consume it: the internal-inconsistency path always logs
        // at `error!`; the client-caused paths log at `debug!`, so skip the
        // closure (and its `format!`) entirely when DEBUG is disabled.
        let detail_str = if is_internal_inconsistency || tracing::enabled!(tracing::Level::DEBUG) {
            Some(details())
        } else {
            None
        };
        let detail_display = detail_str.as_deref().unwrap_or("");

        if !self.fail_on_uninspectable_body {
            if is_internal_inconsistency {
                error!(
                    reason,
                    action,
                    status_code,
                    details = %detail_display,
                    "ai_request_guard: internal inconsistency - uninspectable request body allowed by compatibility mode"
                );
            } else {
                debug!(
                    reason,
                    action,
                    status_code,
                    details = %detail_display,
                    "ai_request_guard: uninspectable request body allowed by compatibility mode"
                );
            }
            return PluginResult::Continue;
        }

        if is_internal_inconsistency {
            error!(
                reason,
                action,
                status_code,
                details = %detail_display,
                "ai_request_guard: rejecting uninspectable request body due to internal inconsistency"
            );
        } else {
            debug!(
                reason,
                action,
                status_code,
                details = %detail_display,
                "ai_request_guard: rejecting uninspectable request body"
            );
        }
        let client_details = match reason {
            "empty_body" => "JSON request body is empty",
            "non_utf8_body" => "JSON request body is not valid UTF-8",
            "unsupported_charset" => "JSON request body declares a charset other than UTF-8",
            "malformed_json" => "Malformed JSON request body",
            "ambiguous_json" => {
                "Ambiguous JSON request body (duplicate object member names or an over-budget document)"
            }
            "compressed_body" => "Compressed request body could not be inspected",
            "malformed_grpc_frames" => "Request body is not a complete sequence of gRPC frames",
            "compressed_grpc_message" => "Compressed gRPC request message could not be inspected",
            _ => "Request body could not be inspected",
        };
        ctx.metadata
            .insert(ACTION_METADATA_KEY.to_string(), "reject".to_string());
        ctx.metadata.insert(
            REASON_METADATA_KEY.to_string(),
            "uninspectable_body".to_string(),
        );
        PluginResult::Reject {
            status_code,
            body: serde_json::json!({
                "error": "Request body uninspectable",
                "details": client_details,
            })
            .to_string(),
            headers: HashMap::new(),
        }
    }
}

/// Rejection title for a `model` field that is entirely absent from the body.
const MISSING_MODEL_FIELD_TITLE: &str = "Missing required model field";
/// Rejection title for a `model` field that is present but unusable — an empty/
/// whitespace string or a non-string value. Both arms share this title so the
/// "present but invalid" responses cannot drift apart.
const INVALID_MODEL_FIELD_TITLE: &str = "Invalid model field";

/// Build the rejection for a `model` field that violates the required model
/// policy. `error` is the title; the shared `details` string documents the
/// constraint for both the missing and present-but-invalid cases.
fn model_field_rejection(reason: &'static str, error: &'static str) -> PolicyRejection {
    PolicyRejection::new(
        reason,
        error,
        "The 'model' field must be a non-empty string when model policy is configured",
    )
}

/// One policy rejection: a fixed-cardinality `reason` code published as
/// decision metadata, plus the client-facing `error` title and `details`.
#[derive(Clone)]
struct PolicyRejection {
    reason: &'static str,
    error: String,
    details: String,
}

impl PolicyRejection {
    fn new(reason: &'static str, error: impl Into<String>, details: impl Into<String>) -> Self {
        Self {
            reason,
            error: error.into(),
            details: details.into(),
        }
    }
}

/// Record a policy rejection as decision metadata and build the 400 response.
fn policy_reject(
    ctx: &mut RequestContext,
    rejection: PolicyRejection,
    stage: &'static str,
) -> PluginResult {
    debug!(
        reason = rejection.reason,
        stage, "ai_request_guard: validation failed: {} - {}", rejection.error, rejection.details
    );
    ctx.metadata
        .insert(ACTION_METADATA_KEY.to_string(), "reject".to_string());
    ctx.metadata.insert(
        REASON_METADATA_KEY.to_string(),
        rejection.reason.to_string(),
    );
    PluginResult::Reject {
        status_code: 400,
        body: serde_json::json!({
            "error": rejection.error,
            "details": rejection.details,
        })
        .to_string(),
        headers: HashMap::new(),
    }
}

/// Which token mutations one pass applied.
#[derive(Debug, Clone, Copy, Default)]
struct TokenMutation {
    clamped: bool,
    injected: bool,
}

impl TokenMutation {
    fn modified(self) -> bool {
        self.clamped || self.injected
    }

    fn reason(self) -> Option<&'static str> {
        match (self.clamped, self.injected) {
            (true, true) => Some("max_tokens_clamped_and_default_injected"),
            (true, false) => Some("max_tokens_clamped"),
            (false, true) => Some("default_max_tokens_injected"),
            (false, false) => None,
        }
    }
}

/// Record a clamp / default-cap rewrite as decision metadata.
fn record_token_mutation(ctx: &mut RequestContext, mutation: TokenMutation) {
    if let Some(reason) = mutation.reason() {
        ctx.metadata
            .insert(ACTION_METADATA_KEY.to_string(), "modify".to_string());
        ctx.metadata
            .insert(REASON_METADATA_KEY.to_string(), reason.to_string());
    }
}

/// Present, not `null`, and not a blank string. Other value types are accepted:
/// `required_metadata_fields` constrains presence, not type.
fn is_supplied_metadata_value(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::String(text)) => !text.trim().is_empty(),
        Some(_) => true,
    }
}

/// Run `check` over every request document of the body (see
/// [`for_each_request_document_mut`], its mutable counterpart, which leaves a
/// batch entry without a request object untouched). Such an entry fails closed
/// here rather than being skipped.
fn check_request_documents(
    json: &Value,
    mut check: impl FnMut(&Value) -> Result<(), PolicyRejection>,
) -> Result<(), PolicyRejection> {
    if body_is_request_document(json) {
        check(json)?;
    }
    for batch in request_batches(json) {
        for request in batch.requests() {
            let Some(request) = request else {
                return Err(PolicyRejection::new(
                    "invalid_batch_entry",
                    "Invalid batch request entry",
                    format!(
                        "Every batch request entry must carry a '{}' object",
                        batch.request_member()
                    ),
                ));
            };
            check(request)?;
        }
    }
    Ok(())
}

/// Models selected by the request path, for providers that carry the model in
/// the URL rather than the body. `path` is the canonical policy path
/// (`RequestContext::path`), already percent-decoded once and free of encoded
/// separators. Recognized shapes, matched per segment (ASCII
/// case-insensitively) anywhere in the path so a route prefix does not hide
/// them:
///
/// - Gemini / Vertex: `.../models/{model}:{method}` and
///   `.../tunedModels/{model}:{method}`.
/// - Bedrock runtime: `.../model/{modelId}/{converse|converse-stream|invoke|
///   invoke-with-response-stream|count-tokens}`. A model id containing `/`
///   (an unencoded ARN) is rejoined.
/// - Azure OpenAI: `.../openai/deployments/{deployment}/...`; the deployment
///   name is what the operator lists in `allowed_models` / `blocked_models`.
///
/// Every match is returned, so a path that names several models must satisfy
/// policy for all of them.
fn path_model_candidates(path: &str) -> Vec<String> {
    let path = path.split_once('?').map_or(path, |(path, _query)| path);
    let segments: Vec<&str> = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    let mut models = Vec::new();
    for (index, segment) in segments.iter().enumerate() {
        if segment.eq_ignore_ascii_case("models") || segment.eq_ignore_ascii_case("tunedModels") {
            if let Some((model, _method)) = segments
                .get(index + 1)
                .and_then(|next| next.split_once(':'))
            {
                push_path_model(&mut models, model);
            }
        } else if segment.eq_ignore_ascii_case("model") {
            if let Some(rest) = segments.get(index + 1..)
                && let Some(action) = rest.iter().copied().rposition(is_bedrock_model_action)
                && let Some(model_segments) = rest.get(..action)
                && !model_segments.is_empty()
            {
                push_path_model(&mut models, &model_segments.join("/"));
            }
        } else if segment.eq_ignore_ascii_case("deployments")
            && index
                .checked_sub(1)
                .and_then(|previous| segments.get(previous))
                .is_some_and(|previous| previous.eq_ignore_ascii_case("openai"))
            && let Some(deployment) = segments.get(index + 1)
        {
            push_path_model(&mut models, deployment);
        }
    }
    models
}

fn push_path_model(models: &mut Vec<String>, model: &str) {
    let model = model.trim();
    if !model.is_empty() {
        models.push(model.to_string());
    }
}

fn is_bedrock_model_action(segment: &str) -> bool {
    [
        "converse",
        "converse-stream",
        "invoke",
        "invoke-with-response-stream",
        "count-tokens",
    ]
    .iter()
    .any(|action| segment.eq_ignore_ascii_case(action))
}

/// Whether `path` ends in one of Ollama's native generation endpoints,
/// `/api/chat` or `/api/generate`. A route prefix does not hide it.
fn is_ollama_generation_path(path: &str) -> bool {
    let path = path.split_once('?').map_or(path, |(path, _query)| path);
    let mut segments = path.rsplit('/').filter(|segment| !segment.is_empty());
    segments.next().is_some_and(|last| {
        last.eq_ignore_ascii_case("chat") || last.eq_ignore_ascii_case("generate")
    }) && segments
        .next()
        .is_some_and(|parent| parent.eq_ignore_ascii_case("api"))
}

fn schema_matches(json: &Value, supported_schema: SupportedSchema) -> bool {
    match supported_schema {
        SupportedSchema::ChatCompletions => looks_like_chat_completions(json),
        SupportedSchema::Responses => looks_like_responses(json),
        SupportedSchema::ProviderNative => looks_like_provider_native(json),
        SupportedSchema::BedrockConverse => looks_like_bedrock_converse(json),
        SupportedSchema::Ollama => looks_like_ollama(json),
        SupportedSchema::Auto => {
            looks_like_chat_completions(json)
                || looks_like_responses(json)
                || looks_like_provider_native(json)
                || looks_like_legacy_completions(json)
        }
    }
}

fn schema_rejection_details(supported_schema: SupportedSchema) -> String {
    let expected = match supported_schema {
        SupportedSchema::ChatCompletions => "OpenAI Chat Completions",
        SupportedSchema::Responses => "OpenAI Responses API",
        SupportedSchema::ProviderNative => "provider-native AI",
        SupportedSchema::BedrockConverse => "Amazon Bedrock Converse",
        SupportedSchema::Ollama => "Ollama",
        SupportedSchema::Auto => "a supported AI",
    };
    format!("Request body does not match {expected} schema coverage")
}

fn looks_like_chat_completions(json: &Value) -> bool {
    json.get("messages").and_then(Value::as_array).is_some()
        && json.get("input").is_none()
        && json.get("instructions").is_none()
        && json.get("contents").is_none()
        && json.get("systemInstruction").is_none()
        && json.get("system_instruction").is_none()
        && json.get("inferenceConfig").is_none()
        && json.get("generationConfig").is_none()
        && json.get("generation_config").is_none()
        // Provider-native top-level markers disqualify the body from the OpenAI
        // Chat Completions family even when it also carries a `messages` array
        // (e.g. Anthropic `{"system": ..., "messages": [...]}`, Cohere
        // `preamble`/`message`/`chat_history`, TGI `inputs`, RAG `documents`). In
        // strict `chat_completions` mode these must be rejected rather than
        // admitted as chat schema.
        && json.get("system").is_none()
        && json.get("preamble").is_none()
        && json.get("message").is_none()
        && json.get("chat_history").is_none()
        && json.get("inputs").is_none()
        && json.get("documents").is_none()
        && json.get("retrieved_context").is_none()
        && json.get("tool_results").is_none()
}

fn looks_like_responses(json: &Value) -> bool {
    json.get("input").is_some()
        || json.get("instructions").is_some()
        || json.get("previous_response_id").is_some()
}

fn looks_like_provider_native(json: &Value) -> bool {
    json.get("system").is_some()
        || json.get("systemInstruction").is_some()
        || json.get("system_instruction").is_some()
        || json.get("contents").is_some()
        || json.get("generationConfig").is_some()
        || json.get("generation_config").is_some()
        || json.get("inferenceConfig").is_some()
        || json.get("preamble").is_some()
        || json.get("message").is_some()
        || json.get("chat_history").is_some()
        || json.get("documents").is_some()
        || json.get("retrieved_context").is_some()
        || json.get("tool_results").is_some()
        // Amazon Titan text-generation is provider-native: the prompt lives in
        // `inputText` and the output cap in `textGenerationConfig.maxTokenCount`
        // (read by `largest_output_cap` / `clamp_output_caps`). Without
        // these markers a strict `provider_native` config rejects Titan bodies
        // before the documented `textGenerationConfig` reject/clamp logic runs.
        || json.get("inputText").is_some()
        || json.get("textGenerationConfig").is_some()
        // Hugging Face TGI uses `inputs` with generation controls nested under
        // `parameters` (not the legacy top-level `max_new_tokens` alias).
        || json.get("inputs").is_some()
        // Anthropic Messages and Cohere v2 can be indistinguishable from
        // OpenAI-style chat when they carry only a `messages` array.
        || json.get("messages").and_then(Value::as_array).is_some()
        // Google Vertex legacy `predict`, whose prompt lives in
        // `instances[].prompt` and now counts toward `max_prompt_characters`.
        || looks_like_vertex_predict(json)
        // Ollama `/api/generate`: a `prompt` with the model settings in
        // `options`.
        || carries_ollama_options(json)
}

/// Amazon Bedrock Converse (`supported_schema: bedrock_converse`): a `messages`
/// array, with the optional `system`, `inferenceConfig`, `toolConfig`, and
/// `additionalModelRequestFields` members.
fn looks_like_bedrock_converse(json: &Value) -> bool {
    json.get("messages").and_then(Value::as_array).is_some()
}

/// Ollama's native API (`supported_schema: ollama`): `/api/chat` carries a
/// `messages` array and `/api/generate` a `prompt`.
fn looks_like_ollama(json: &Value) -> bool {
    json.get("messages").and_then(Value::as_array).is_some()
        || json.get("prompt").and_then(Value::as_str).is_some()
}

/// Whether the body carries its model settings where Ollama reads them, in an
/// `options` object (`null` is an unset one). Hugging Face inference requests
/// have an `options` object beside `inputs`, so that shape alone is not Ollama.
fn carries_ollama_options(json: &Value) -> bool {
    json.get("options")
        .is_some_and(|options| options.is_object() || options.is_null())
        && (json.get("inputs").is_none()
            || json.get("messages").is_some()
            || json.get("prompt").is_some())
}

/// Google Vertex legacy `predict`: `{"instances": [{"prompt": "..."}], ...}`.
///
/// Shape-qualified rather than a bare `instances` key, because this predicate
/// decides what a strict `supported_schema` config ADMITS: `instances` is an
/// ordinary word in unrelated JSON, so a bare key would admit non-AI bodies as
/// provider-native. Requiring an entry that actually carries a `prompt` binds
/// admission to the same field `count_prompt_characters` counts. This mirrors
/// the shape-qualification the sibling `ai_semantic_firewall` applies to
/// Anthropic batch `requests` for the same reason.
fn looks_like_vertex_predict(json: &Value) -> bool {
    let Some(instances) = json.get("instances").and_then(Value::as_array) else {
        return false;
    };
    let carries_prompt = |instance: &Value| instance.get("prompt").is_some();
    instances.iter().any(carries_prompt)
}

/// Recognizes legacy text-completion and text-generation bodies that carry a
/// single prompt string instead of a message array: OpenAI legacy completions
/// (`{"model", "prompt"}`), TGI/HuggingFace text-generation
/// (`{"inputs", "parameters":{"max_new_tokens":...}}`), and Amazon Titan
/// text-generation (`{"inputText", "textGenerationConfig"}`).
/// `prompt`/`inputs`/`inputText` are in `TOP_LEVEL_PROMPT_FIELDS`,
/// `max_new_tokens`/`max_tokens_to_sample` are honored as token fields, and
/// `textGenerationConfig.maxTokenCount` is read by `largest_output_cap` /
/// `clamp_output_caps`, so strict mode must admit these shapes rather than
/// reject them as unsupported.
fn looks_like_legacy_completions(json: &Value) -> bool {
    json.get("prompt").is_some()
        || json.get("inputs").is_some()
        || json.get("inputText").is_some()
        || json.get("textGenerationConfig").is_some()
}

/// A provider shape whose backend reads the output cap from a field of its own.
///
/// `default_max_tokens` fills that field for every shape the body matches. The
/// markers are request-controlled, so a body that matches several shapes gets
/// the default in each of them: one marker must not decide that the field of
/// another backend stays empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NativeCap {
    Gemini,
    Bedrock,
    TextGeneration,
    Ollama,
}

impl NativeCap {
    const ALL: [Self; 4] = [
        Self::Gemini,
        Self::Bedrock,
        Self::TextGeneration,
        Self::Ollama,
    ];

    /// The dialect the operator bound with `supported_schema`. That is
    /// configuration and not a request marker, so it applies to every body,
    /// also to one without any marker (a Converse body may omit
    /// `inferenceConfig`, an Ollama body `options`).
    fn declared_by(schema: SupportedSchema) -> Option<Self> {
        match schema {
            SupportedSchema::BedrockConverse => Some(Self::Bedrock),
            SupportedSchema::Ollama => Some(Self::Ollama),
            _ => None,
        }
    }

    /// Whether the request has this provider's shape.
    fn matches(self, json: &Value, route: &RequestRoute) -> bool {
        let carries = |fields: &[&str]| fields.iter().any(|field| json.get(*field).is_some());
        match self {
            Self::Gemini => carries(&[
                "generationConfig",
                "generation_config",
                "contents",
                "systemInstruction",
                "system_instruction",
            ]),
            Self::Bedrock => carries(&["inferenceConfig"]),
            Self::TextGeneration => carries(&["inputs"]),
            Self::Ollama => route.ollama || carries_ollama_options(json),
        }
    }

    /// The spellings of the container and of the cap field in it, canonical
    /// first.
    fn location(self) -> ([&'static str; 2], [&'static str; 2]) {
        match self {
            Self::Gemini => (GEMINI_GENERATION_CONTAINERS, GEMINI_MAX_OUTPUT_FIELDS),
            Self::Bedrock => (["inferenceConfig"; 2], ["maxTokens"; 2]),
            Self::TextGeneration => (["parameters"; 2], ["max_new_tokens"; 2]),
            Self::Ollama => (["options"; 2], ["num_predict"; 2]),
        }
    }

    /// The shared cap fields at [`Self::location`].
    fn fields(self) -> impl Iterator<Item = &'static OutputCapField> {
        let (containers, fields) = self.location();
        OUTPUT_CAP_FIELDS.iter().filter(move |cap| {
            cap.container()
                .is_some_and(|container| containers.contains(&container))
                && fields.contains(&cap.field())
        })
    }

    /// Whether the client set a cap in this provider's own field. A cap in the
    /// field of another provider does not count, because this backend ignores
    /// it. Neither does JSON `null` or a number that means "no limit": both
    /// leave the output uncapped, so the default replaces them.
    fn is_supplied(self, json: &Value) -> bool {
        self.fields().any(|cap| {
            !matches!(
                cap.read(json, CapBackend::Any),
                Ok(OutputCap::Unset | OutputCap::NoLimit)
            )
        })
    }

    /// Whether this provider's own field carries a number the backend applies.
    fn is_capped(self, json: &Value) -> bool {
        self.fields()
            .any(|cap| matches!(cap.read(json, CapBackend::Any), Ok(OutputCap::Tokens(_))))
    }

    /// Write `default` into this provider's field, creating the container when
    /// it is absent or JSON `null`. The client's spelling is kept. Returns
    /// `false` when the container is not an object, or when the backend would
    /// read `default` as "no limit".
    fn inject(self, request: &mut serde_json::Map<String, Value>, default: u64) -> bool {
        if !self
            .fields()
            .all(|cap| cap.can_express(default, CapBackend::Any))
        {
            return false;
        }
        let (containers, fields) = self.location();
        let container = spelling_in_use(request, containers);
        let container = request.entry(container).or_insert(Value::Null);
        if container.is_null() {
            *container = Value::Object(serde_json::Map::new());
        }
        let Some(container) = container.as_object_mut() else {
            return false;
        };
        let field = spelling_in_use(container, fields);
        container.insert(field.to_string(), Value::from(default));
        true
    }
}

/// The caps `default_max_tokens` puts into one request.
struct DefaultCapPlan {
    /// The native fields to fill.
    native: Vec<NativeCap>,
    /// Also cap the request in its family's top-level field.
    top_level: bool,
}

/// Decide where `default_max_tokens` goes.
///
/// Every native shape the body matches gets the default in its own field. The
/// top-level fallback exists because those markers are request-controlled: a
/// client can append `generationConfig`, `inferenceConfig`, `contents`, or
/// `options` to an OpenAI-shaped body, and the default must not land only in a
/// field the real (top-level-capped) upstream ignores. So the fallback is
/// wanted whenever the body carries a prompt field that a top-level-capped
/// upstream reads (see [`has_top_level_prompt_marker`]), and when no native
/// shape matches at all. An unambiguously provider-native body (Gemini
/// `contents`, TGI `inputs`) is left to its native cap only, so a strict
/// provider backend is not handed an unsupported top-level field.
///
/// A dialect the operator declared is authoritative: the markers of the body
/// decide nothing. For `bedrock_converse` only the native field is filled. For
/// `ollama` the top-level field is filled as well, because Ollama reads
/// `options.num_predict` on its native API and the top-level field on its
/// OpenAI-compatible one, and ignores the other field on both.
///
/// Bedrock Converse carries a top-level prompt marker (`messages`) as well, but
/// the AWS Converse API rejects an unexpected top-level `max_tokens`. A
/// model-less `{messages, inferenceConfig}` body is, however, also what an
/// OpenAI-compatible backend that derives the model outside the JSON body
/// receives (Azure OpenAI / deployment-in-URL routes), so absence of `model`
/// cannot prove Converse. The fallback is dropped only when the operator
/// declared a provider-native backend (`supported_schema: provider_native`);
/// in `auto` or OpenAI-family modes the guard keeps it. Ollama ignores a
/// top-level field it does not know, so its native bodies keep the fallback.
fn default_cap_plan(json: &Value, schema: SupportedSchema, route: &RequestRoute) -> DefaultCapPlan {
    if let Some(declared) = NativeCap::declared_by(schema) {
        return DefaultCapPlan {
            native: vec![declared],
            top_level: declared == NativeCap::Ollama,
        };
    }
    let native: Vec<NativeCap> = NativeCap::ALL
        .into_iter()
        .filter(|cap| cap.matches(json, route))
        .collect();
    let bedrock_native = matches!(schema, SupportedSchema::ProviderNative)
        && native.as_slice() == [NativeCap::Bedrock];
    DefaultCapPlan {
        top_level: native.is_empty() || (has_top_level_prompt_marker(json) && !bedrock_native),
        native,
    }
}

/// Which backend will read the caps of `json`, as far as the operator's
/// configuration, the path, or the body tells. An OpenAI-shaped request on any
/// other route says nothing about it, so [`CapBackend::Any`] keeps a zero there
/// as the plain number it is to most backends.
fn cap_backend(json: &Value, schema: SupportedSchema, route: &RequestRoute) -> CapBackend {
    let ollama = match NativeCap::declared_by(schema) {
        Some(declared) => declared == NativeCap::Ollama,
        None => NativeCap::Ollama.matches(json, route),
    };
    if ollama {
        CapBackend::Ollama
    } else {
        CapBackend::Any
    }
}

/// The top-level cap fields the body needs: one list for each top-level-capped
/// family whose markers it carries. Any field of a list is that family's cap,
/// and the default goes into the first one.
///
/// The Responses API reads `max_output_tokens`; every other top-level-capped
/// family (Chat Completions, legacy completions, Anthropic Messages, Cohere)
/// reads `max_tokens`. An upstream may ignore members it does not know, so a
/// body with markers of both does not show which endpoint reads it, and needs
/// both fields. Provider-native families cap via their own container
/// ([`NativeCap`]).
///
/// Only a family's own fields count. A stray alias of another provider that an
/// OpenAI-family upstream ignores (a TGI `max_new_tokens`, a Gemini
/// `maxOutputTokens`, or a Bedrock `maxTokens` at the top level of a chat body)
/// must not be mistaken for the real cap. `max_completion_tokens` belongs to
/// Chat Completions alone: a completions endpoint takes a `prompt` and reads
/// only `max_tokens`.
fn top_level_cap_families(json: &Value) -> impl Iterator<Item = &'static [&'static str]> {
    let responses = looks_like_responses(json);
    let chat = json.get("messages").is_some();
    // The Responses API has a `prompt` too: an object that names a template.
    let prompt = json
        .get("prompt")
        .is_some_and(|prompt| !(prompt.is_null() || (responses && prompt.is_object())));
    let completions = prompt || json.get("message").is_some() || json.get("chat_history").is_some();

    let chat_or_completions: &'static [&'static str] = if chat && !prompt {
        &["max_tokens", "max_completion_tokens"]
    } else {
        &["max_tokens"]
    };
    let responses_api: &'static [&'static str] = &["max_output_tokens"];
    [
        (chat || completions || !responses).then_some(chat_or_completions),
        responses.then_some(responses_api),
    ]
    .into_iter()
    .flatten()
}

/// True when the body carries a top-level prompt field that an OpenAI-compatible
/// (top-level-capped) upstream reads, so a top-level cap would actually bound its
/// output. Covers every top-level-capped family: `messages` (OpenAI Chat,
/// Anthropic Messages, Cohere v2, Bedrock Converse), `prompt` (legacy
/// completions), `input` / `instructions` / `previous_response_id` (Responses),
/// and `message` / `chat_history` (Cohere v1). The provider-native prompt fields
/// `contents` (Gemini), `inputs` (TGI), and `inputText` (Titan) are deliberately
/// excluded — those bodies cap via their native container, so a client-spoofed
/// provider-native marker on a top-level-shaped body must NOT divert the default
/// away from the top level (the #1950 bypass), while an unambiguously native body
/// (a native container and none of these prompts) is left to its native cap only
/// and a strict provider backend is not handed an unsupported top-level field.
/// Bedrock Converse is the irreducible exception: it shares `messages` with
/// OpenAI, so it is treated as top-level-capable and fail-closed-capped. See
/// [`default_cap_plan`].
fn has_top_level_prompt_marker(json: &Value) -> bool {
    const TOP_LEVEL_PROMPT_MARKERS: &[&str] = &[
        "messages",
        "prompt",
        "input",
        "instructions",
        "previous_response_id",
        "message",
        "chat_history",
    ];
    TOP_LEVEL_PROMPT_MARKERS
        .iter()
        .any(|field| json.get(*field).is_some())
}

/// Write `default` into every place [`default_cap_plan`] names that has no cap,
/// and in place of every value that asks for no limit.
fn inject_default_max_tokens(
    json: &mut Value,
    default: u64,
    schema: SupportedSchema,
    route: &RequestRoute,
) -> bool {
    let plan = default_cap_plan(json, schema, route);
    // Some backends prefer their own field to the family's one, so a "no limit"
    // in any field has to go, also when the plan does not name that field.
    let backend = cap_backend(json, schema, route);
    let mut modified = replace_no_limit(json, default, backend);
    // Never write a number that the backend reads as "no limit". The final pass
    // refuses the request then.
    let missing: Vec<&'static str> = top_level_cap_families(json)
        .filter(|_| plan.top_level)
        .filter(|fields| {
            !fields
                .iter()
                .any(|field| is_present_value(json.get(*field)))
        })
        .filter_map(|fields| fields.first().copied())
        .filter(|field| {
            output_cap_field(None, field).is_some_and(|cap| cap.can_express(default, backend))
        })
        .collect();
    let uncapped: Vec<NativeCap> = plan
        .native
        .into_iter()
        .filter(|cap| !cap.is_supplied(json))
        .collect();
    let Some(request) = json.as_object_mut() else {
        return modified;
    };
    for field in missing {
        request.insert(field.to_string(), Value::from(default));
        modified = true;
    }
    // A malformed provider container skips the native insertion; the top-level
    // cap above remains in place for compatible upstreams.
    for cap in uncapped {
        modified |= cap.inject(request, default);
    }
    modified
}

/// Whether the final request still carries every cap that
/// [`inject_default_max_tokens`] would require for this body shape, and none
/// that asks for no limit.
fn has_required_default_token_cap(
    json: &Value,
    schema: SupportedSchema,
    route: &RequestRoute,
) -> bool {
    let plan = default_cap_plan(json, schema, route);
    (!plan.top_level || top_level_numeric_caps_present(json))
        && plan.native.iter().all(|cap| cap.is_capped(json))
        && !matches!(
            largest_output_cap(json, cap_backend(json, schema, route)),
            Ok(OutputCap::NoLimit)
        )
}

/// Whether every top-level family the body matches has a number as its cap.
fn top_level_numeric_caps_present(json: &Value) -> bool {
    top_level_cap_families(json).all(|fields| {
        fields
            .iter()
            .any(|field| is_valid_integer_control(json.get(*field)))
    })
}

fn count_message_entries(json: &Value) -> u64 {
    let mut total = 0u64;
    total = total.saturating_add(count_message_array(json.get("messages")));
    total = total.saturating_add(count_message_array(json.get("input")));
    total = total.saturating_add(count_message_array(json.get("contents")));
    total = total.saturating_add(count_message_array(json.get("chat_history")));
    // Cohere-native requests carry the current user turn in a top-level
    // `message` string (the prior turns live in `chat_history`). Count it as one
    // entry so `max_messages` reflects the full conversation length; without it a
    // request with N `chat_history` entries plus a current `message` is counted
    // as N and slips one message past the cap.
    if json
        .get("message")
        .and_then(Value::as_str)
        .is_some_and(|message| !message.is_empty())
    {
        total = total.saturating_add(1);
    }
    total
}

fn count_message_array(value: Option<&Value>) -> u64 {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter(|item| match item {
                Value::String(_) => true,
                Value::Object(obj) => {
                    !is_typed_non_text_content_part(obj)
                        && (obj.contains_key("role")
                            || obj.contains_key("content")
                            || obj.contains_key("parts")
                            || obj.contains_key("message"))
                }
                _ => false,
            })
            .count() as u64,
        _ => 0,
    }
}

/// Counts Unicode scalar values in model-visible request text, not UTF-8 bytes.
///
/// The extraction mirrors `ai_prompt_shield`'s content-mode coverage for chat
/// messages, Responses `input`/`instructions`, Anthropic top-level `system`,
/// and multimodal text parts. It extends that baseline for policy fields that
/// affect prompt cost/risk: tool definitions, tool-call arguments, and common
/// RAG/document fields. Non-text multimodal parts are intentionally ignored.
fn count_prompt_characters(json: &Value) -> u64 {
    let mut total = 0u64;

    if let Some(messages) = json.get("messages").and_then(Value::as_array) {
        for message in messages {
            count_text_value(message.get("content"), &mut total);
        }
    }

    // Gemini turns, and the content of its embedding requests.
    for_each_gemini_content(json, &mut |_, content| {
        count_text_value(Some(content), &mut total);
    });
    if let Some(chat_history) = json.get("chat_history") {
        count_text_value(Some(chat_history), &mut total);
        for turn in chat_history.as_array().into_iter().flatten() {
            count_cohere_tools(turn, &mut total);
        }
    }
    count_cohere_tools(json, &mut total);

    for field in TOP_LEVEL_PROMPT_FIELDS {
        count_text_value(json.get(field), &mut total);
    }
    visit_prompt_side_texts(json, &mut |_, _, text| add_chars(&mut total, text));

    count_documents(json.get("documents"), &mut total);

    for field in ["retrieved_context", "tool_results", "toolResults"] {
        count_text_value(json.get(field), &mut total);
    }

    // Azure OpenAI "On Your Data": the per-data-source instruction in
    // `data_sources[].parameters.role_information` is sent to the model and
    // billed as input, so it must count toward `max_prompt_characters`.
    // Scoped to that exact field (not the whole `parameters` object, which holds
    // non-prompt config such as endpoints/keys/index names) so the cap reflects
    // model-visible text, consistent with how other RAG fields are counted.
    count_data_source_role_information(json, &mut total);

    // Google Vertex legacy `predict`: the prompt lives in `instances[].prompt`
    // and no other counted field reaches it, so `{"instances": [{"prompt":
    // "<huge prompt>"}]}` bypassed the cap entirely. Scoped to `prompt` —
    // the surrounding instance fields are prediction inputs and identifiers,
    // not model-visible prose — matching the `$.instances[*].prompt` path the
    // sibling `ai_semantic_firewall` and `ai_prompt_shield` plugins read.
    if let Some(instances) = json.get("instances").and_then(Value::as_array) {
        for instance in instances {
            count_text_value(instance.get("prompt"), &mut total);
        }
    }

    // Tool definitions, under every member that a provider lists them in.
    let definitions = tool_lists(json)
        .map(|(_, tools)| tools)
        .chain(replayed_tool_lists(json).map(|(_, _, tools)| tools));
    for tools in definitions {
        count_definition_text(tools, &mut total);
    }
    count_tool_argument_fields(json, &mut total);

    // The schema of the answer and the template arguments.
    for member in structured_members(json) {
        count_definition_text(member.value, &mut total);
    }

    total
}

fn count_text_value(value: Option<&Value>, total: &mut u64) {
    let Some(value) = value else {
        return;
    };
    match value {
        Value::String(text) => add_chars(total, text),
        Value::Array(items) => {
            for item in items {
                count_text_value(Some(item), total);
            }
        }
        Value::Object(obj) => {
            // An earlier answer that cites its sources. Beside whatever else the
            // block is.
            if obj.contains_key("citationsContent") {
                count_cited_answer(value, total);
            }
            // Documents, search results, and tool results re-fed to the model
            // are often the largest text in the turn. They keep it below the
            // block, so they are counted before the arms that return on the
            // block's own `type`.
            // Binary document sources and media parts are not counted.
            if count_context_block(value, total) {
                return;
            }
            if let Some(part_type) = obj.get("type").and_then(Value::as_str)
                && is_text_content_part_type(part_type)
            {
                count_text_value(obj.get("text").or_else(|| obj.get("content")), total);
                return;
            }
            if is_typed_non_text_content_part(obj) {
                return;
            }
            if let Some(parts) = obj.get("parts") {
                count_text_value(Some(parts), total);
            } else if let Some(content) = obj.get("content") {
                count_text_value(Some(content), total);
            } else if let Some(guard_content) = obj.get("guardContent") {
                // Bedrock Converse guarded text, nested
                // (`{"text": {"text": "..."}}`) or flat
                // (`{"text": "..."}`); the recursive call counts either.
                count_text_value(guard_content.get("text"), total);
            } else if let Some(message) = obj.get("message") {
                count_text_value(Some(message), total);
            } else if let Some(text) = obj.get("text") {
                count_text_value(Some(text), total);
            }
        }
        _ => {}
    }
}

/// Counts the document, search-result, and tool text of one content block,
/// Gemini part, or Responses API item, plus a stray `text` beside it. Returns
/// whether `block` is one of those shapes (see [`visit_context_block`]).
fn count_context_block(block: &Value, total: &mut u64) -> bool {
    let is_context_block = visit_context_block(block, &mut |_, _, value| {
        value.each_string(&mut |text| add_chars(total, text));
    });
    if is_context_block && let Some(text) = block.get("text").and_then(Value::as_str) {
        add_chars(total, text);
    }
    is_context_block
}

/// Counts a Bedrock Converse `citationsContent` block that the client replays: the
/// answer, and the passages and names of its sources.
///
/// The `citations[]` of an Anthropic text block are not counted. Anthropic does
/// not count them as input either: the model reads the documents themselves.
fn count_cited_answer(block: &Value, total: &mut u64) {
    for part in cited_answer_parts(block) {
        count_text_value(Some(part), total);
    }
    visit_cited_answer_sources(block, &mut |_, text| add_chars(total, text));
}

/// Counts the tool exchange of a Cohere v1 body or history turn.
fn count_cohere_tools(turn: &Value, total: &mut u64) {
    visit_cohere_tools(turn, &mut |_, _, value| {
        value.each_string(&mut |text| add_chars(total, text));
    });
}

/// Counts model-visible text in the top-level `documents` RAG array: every
/// eligible member of each entry (see [`visit_rag_document`]), because the
/// provider serializes all of them into the prompt.
///
/// Member *names* are deliberately not counted: like the JSON-Schema boilerplate
/// keys excluded from tool definitions, they are structure rather than
/// operator-supplied prose.
fn count_documents(documents: Option<&Value>, total: &mut u64) {
    let documents = match documents {
        Some(Value::Array(documents)) => documents.as_slice(),
        Some(document) => std::slice::from_ref(document),
        None => &[],
    };
    for document in documents {
        visit_rag_document(document, &mut |_, _, value| {
            value.each_string(&mut |text| add_chars(total, text));
        });
    }
}

fn is_text_content_part_type(part_type: &str) -> bool {
    matches!(part_type, "text" | "input_text" | "output_text")
}

fn is_typed_non_text_content_part(obj: &serde_json::Map<String, Value>) -> bool {
    obj.get("type")
        .and_then(Value::as_str)
        .is_some_and(|part_type| !is_text_content_part_type(part_type))
        && !obj.contains_key("role")
        && !obj.contains_key("content")
        && !obj.contains_key("parts")
        && !obj.contains_key("message")
}

/// Counts the text of a definition: of tools, or of the answer. Only string
/// *values* are counted, mirroring `count_text_value`: JSON-Schema boilerplate
/// keys (`type`, `properties`, `description`, `parameters`, `enum`, ...) describe
/// the structure rather than model-visible prompt text, so counting them would
/// inconsistently inflate `max_prompt_characters` and push otherwise small
/// requests over the limit.
fn count_definition_text(value: &Value, total: &mut u64) {
    visit_json_strings(value, &mut |text| add_chars(total, text));
}

/// Counts assistant tool-call argument payloads, scoped to the *legitimate*
/// tool-call locations of the supported schemas rather than any `arguments` key
/// anywhere in the body. Walking the whole tree (the previous behavior) counted
/// unrelated nested `arguments` keys — e.g. `metadata.arguments` or an embedded
/// transcript under `documents` — which is the same arbitrary-nesting
/// false-positive class the system-role scoping (`array_item_has_system_role`)
/// deliberately avoids. Mirroring that structure, we only inspect items of the
/// known message arrays and pull arguments from:
///   * OpenAI Chat Completions: `messages[].tool_calls[]`, that is
///     `function.arguments` or `custom.input`, and the older
///     `messages[].function_call.arguments`
///   * OpenAI Responses function-call items: `input[].arguments`
///   * Anthropic content blocks: `messages[].content[]` entries of
///     `type: "tool_use"` carrying an `input` arguments object
///   * Bedrock Converse content blocks: `messages[].content[].toolUse.input`,
///     the untyped union spelling of the same call
///   * Gemini: `contents[].parts[]` entries carrying `functionCall.args`
///
/// Items [`count_context_block`] reads are left out, because their arguments and
/// results are counted with the text around them.
fn count_tool_argument_fields(json: &Value, total: &mut u64) {
    for field in ["messages", "input", "contents", "chat_history"] {
        for item in one_or_many(json.get(field)) {
            count_item_tool_arguments(item, total);
        }
    }
}

fn count_item_tool_arguments(item: &Value, total: &mut u64) {
    let Value::Object(obj) = item else {
        return;
    };

    // A call that lives at the array-item level without the Responses API
    // `type` (`{"name": ..., "arguments": "..."}`).
    if let Some(arguments) = obj.get("arguments")
        && !is_context_block(item)
    {
        count_argument_value(arguments, total);
    }

    // OpenAI Chat Completions assistant message: the calls of `tool_calls[]`,
    // or the single call of the older `function_call`.
    if let Some(Value::Array(tool_calls)) = obj.get("tool_calls") {
        for call in tool_calls {
            for (wrapper, input) in TOOL_CALL_WRAPPERS {
                if let Some(input) = call.get(wrapper).and_then(|held| held.get(input)) {
                    count_argument_value(input, total);
                }
            }
        }
    }
    if let Some(arguments) = obj
        .get("function_call")
        .and_then(|call| call.get("arguments"))
    {
        count_argument_value(arguments, total);
    }

    // Anthropic and Bedrock Converse assistant messages both carry tool calls as
    // `content[]` blocks, but in two different spellings, and each needs its own
    // arm:
    //
    // * Anthropic Messages uses a typed block (`type: "tool_use"`, or
    //   `server_tool_use` / `mcp_tool_use`) whose `input` object is the
    //   model-emitted arguments.
    // * The canonical Converse `ContentBlock` union instead carries an untyped
    //   `{"toolUse": {"toolUseId", "name", "input"}}` member, which never matches
    //   the typed arm. `count_text_value` does not reach it either — the block
    //   exposes no `text`/`content`/`parts` member of its own — so its arguments,
    //   often the largest text in the turn, are read here.
    //
    // Both are scoped to `input`: the sibling `type`/`toolUseId`/`name`/`id`
    // fields are call plumbing, not model-visible prose, and scoping to the block
    // keeps an unrelated `input` key elsewhere in the body out of the count.
    if let Some(Value::Array(blocks)) = obj.get("content") {
        for block in blocks {
            let Value::Object(block_obj) = block else {
                continue;
            };
            if matches!(
                block_obj.get("type").and_then(Value::as_str),
                Some("tool_use" | "server_tool_use" | "mcp_tool_use")
            ) && let Some(input) = block_obj.get("input")
            {
                count_argument_value(input, total);
            }
            if let Some(input) = block_obj
                .get("toolUse")
                .and_then(|tool_use| tool_use.get("input"))
            {
                count_argument_value(input, total);
            }
        }
    }

    // Gemini: tool calls live in `contents[].parts[]` entries carrying a
    // `functionCall` object whose `args` is the arguments payload. Both
    // ProtoJSON spellings are read.
    for part in one_or_many(obj.get("parts")) {
        for call_member in ["functionCall", "function_call"] {
            if let Some(args) = part
                .get(call_member)
                .and_then(|function_call| function_call.get("args"))
            {
                count_argument_value(args, total);
            }
        }
    }
}

fn count_argument_value(value: &Value, total: &mut u64) {
    match value {
        Value::String(text) => add_chars(total, text),
        Value::Array(items) => {
            for item in items {
                count_argument_value(item, total);
            }
        }
        Value::Object(obj) => {
            for value in obj.values() {
                count_argument_value(value, total);
            }
        }
        _ => {}
    }
}

/// All Azure "On Your Data" data-source items, across BOTH the GA snake_case
/// `data_sources` and the original extensions-API camelCase `dataSources` arrays.
/// Both keys are iterated rather than short-circuited on the first one present:
/// `Option::or_else` only falls through on `None`, so a body that pairs an
/// empty/`null` `data_sources` with a populated `dataSources` (or vice versa)
/// would otherwise slip the second array past the guard. Mirrors the file's
/// `tool_results` / `toolResults` both-keys handling.
fn azure_data_source_items(json: &Value) -> impl Iterator<Item = &Value> {
    ["data_sources", "dataSources"]
        .into_iter()
        .filter_map(|key| json.get(key))
        .filter_map(Value::as_array)
        .flatten()
}

/// Every per-data-source instruction string under `parameters.role_information`
/// (GA) and `parameters.roleInformation` (original extensions API). BOTH inner
/// keys are yielded — like [`azure_data_source_items`] does for the outer keys —
/// rather than short-circuiting on the first present one: `as_str` of an empty
/// string is `Some("")` (not `None`), so an `or_else` chain would let
/// `{role_information: "", roleInformation: "<jailbreak>"}` hide the populated
/// camelCase value from both `block_system_prompts` and `max_prompt_characters`.
/// Keeping a single accessor also keeps those two inspections in agreement.
fn azure_role_information_values(source: &Value) -> impl Iterator<Item = &str> {
    let parameters = source.get("parameters");
    ["role_information", "roleInformation"]
        .into_iter()
        .filter_map(move |key| parameters.and_then(|p| p.get(key)).and_then(Value::as_str))
}

/// Counts the model-visible instruction text under Azure "On Your Data"
/// `data_sources[].parameters.role_information` (and the camelCase
/// `dataSources[].parameters.roleInformation`). Only that string is counted —
/// the rest of `parameters` carries connection/config values (endpoints, keys,
/// index names, embedding settings) that are not sent to the model as prompt
/// text, so counting them would inconsistently inflate `max_prompt_characters`.
fn count_data_source_role_information(json: &Value, total: &mut u64) {
    for source in azure_data_source_items(json) {
        for role_information in azure_role_information_values(source) {
            add_chars(total, role_information);
        }
    }
}

fn add_chars(total: &mut u64, text: &str) {
    *total = total.saturating_add(text.chars().count() as u64);
}

fn contains_system_prompt(json: &Value, aliases: &HashSet<String>) -> bool {
    object_has_system_prompt_field(json, aliases)
        || value_has_system_role(json.get("messages"), aliases)
        || value_has_system_role(json.get("input"), aliases)
        || value_has_system_role(json.get("contents"), aliases)
        || value_has_system_role(json.get("chat_history"), aliases)
        || data_sources_have_role_information(json)
        || replaces_prompt_template(json)
}

/// Whether the request brings its own prompt template (Ollama `template`, vLLM
/// `chat_template`). A template can hold any instructions, and it replaces those
/// of the model's own one.
fn replaces_prompt_template(json: &Value) -> bool {
    let mut found = false;
    visit_prompt_side_texts(json, &mut |kind, _, text| {
        found |= kind == PromptSideText::Template && !text.trim().is_empty();
    });
    found
}

/// Azure OpenAI "On Your Data" requests carry a per-data-source instruction in
/// `data_sources[].parameters.role_information` (or the original extensions-API
/// camelCase `dataSources[].parameters.roleInformation`) — a free-text string
/// that tells the model how to behave. It is a de-facto system prompt: the
/// backend applies it even when the top-level `messages` carry only ordinary
/// `user` turns, so a caller could otherwise smuggle disallowed system/developer
/// instructions past `block_system_prompts`. Treat a NON-BLANK `role_information`
/// on any data source as a system prompt.
///
/// A blank value (empty or whitespace-only) is intentionally allowed — a
/// deliberate departure from the presence-based top-level
/// `object_has_system_prompt_field`: it carries no directive, and Azure clients
/// legitimately include data sources without one, so blocking those would be a
/// false positive. (Non-whitespace invisible characters are not trimmed, so they
/// still block — fail-closed.) Scoped to this exact nested field (both casings) to
/// avoid flagging arbitrary user-supplied text.
fn data_sources_have_role_information(json: &Value) -> bool {
    azure_data_source_items(json)
        .any(|source| azure_role_information_values(source).any(|ri| !ri.trim().is_empty()))
}

fn object_has_system_prompt_field(json: &Value, aliases: &HashSet<String>) -> bool {
    let Some(obj) = json.as_object() else {
        return false;
    };

    for field in BUILTIN_SYSTEM_PROMPT_FIELDS {
        if obj.get(*field).is_some_and(|value| !value.is_null()) {
            return true;
        }
    }

    // Default config carries no aliases: the fixed-field check above already
    // covered the work, so skip the per-key lowercase allocation entirely. Only
    // when an operator opts into aliases do we pay the case-insensitive scan.
    !aliases.is_empty()
        && obj
            .iter()
            .any(|(key, value)| !value.is_null() && aliases.contains(key.to_lowercase().as_str()))
}

/// Checks whether any entry of a message/content array carries a system-prompt
/// role. In every supported schema (OpenAI `messages[]`, Responses `input[]`,
/// Gemini `contents[]`, Cohere `chat_history[]`) the role lives at the top of
/// each array item (`role` for OpenAI/Anthropic/Cohere, `author` for some
/// provider shapes), so we inspect only the item level. Recursing into arbitrary
/// nested values would flag any user-supplied data that happens to contain a
/// `role`/`author` key (e.g. an embedded transcript under `metadata`),
/// producing false-positive system-prompt blocks.
fn value_has_system_role(value: Option<&Value>, aliases: &HashSet<String>) -> bool {
    let Some(Value::Array(items)) = value else {
        return false;
    };
    items
        .iter()
        .any(|item| array_item_has_system_role(item, aliases))
}

fn array_item_has_system_role(item: &Value, aliases: &HashSet<String>) -> bool {
    let Value::Object(obj) = item else {
        return false;
    };
    obj.get("role")
        .and_then(Value::as_str)
        .is_some_and(|role| is_system_prompt_role(role, aliases))
        || obj
            .get("author")
            .and_then(Value::as_str)
            .is_some_and(|role| is_system_prompt_role(role, aliases))
}

fn is_system_prompt_role(role: &str, aliases: &HashSet<String>) -> bool {
    let role_lower = role.to_lowercase();
    BUILTIN_SYSTEM_PROMPT_ROLES.contains(&role_lower.as_str())
        || aliases.contains(role_lower.as_str())
}

#[async_trait]
impl Plugin for AiRequestGuard {
    fn name(&self) -> &str {
        "ai_request_guard"
    }

    fn is_authorize_plugin(&self) -> bool {
        false
    }

    fn priority(&self) -> u16 {
        super::priority::AI_REQUEST_GUARD
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        crate::plugins::PluginHooks::BEFORE_PROXY
    }

    fn supported_protocols(&self) -> &'static [super::ProxyProtocol] {
        super::HTTP_GRPC_PROTOCOLS
    }

    /// Every configuration can refuse a request (the constructor refuses an
    /// instance without a policy), and none of them reads a WebSocket upgrade
    /// or the messages after it, so the route refuses the upgrade.
    fn gates_request_admission(&self) -> bool {
        true
    }

    fn enforces_finalized_request_policy(&self) -> bool {
        true
    }

    fn modifies_request_body(&self) -> bool {
        self.needs_body_transform
    }

    fn requires_request_body_before_before_proxy(&self) -> bool {
        self.requires_request_body
    }

    fn should_buffer_request_body(&self, ctx: &RequestContext) -> bool {
        if !self.requires_request_body || ctx.method != "POST" {
            return false;
        }
        // Once `before_proxy` staged final inspection, keep the body buffered
        // whatever a later header rewrite does to the label: the proxy asks
        // again after header transforms, and the final hook is where a framed
        // or deferred body is judged.
        if ctx.metadata.contains_key(&self.final_inspection_marker) {
            return true;
        }
        // If bounded native-gRPC prefix inspection already proved the body is
        // not gRPC-framed and buffered it, keep buffering enabled so the final
        // hook evaluates the buffered bytes.
        if matches!(
            ctx.native_grpc_prefix_outcome(),
            Some(super::NativeGrpcPrefixOutcome::UnframedBuffered)
        ) {
            return true;
        }
        // Buffer every POST body, except under non-`+json` native gRPC labels:
        // - Missing, non-JSON, or joined values (including untranslated
        //   gRPC-Web labels) are buffered and sniffed in `before_proxy`.
        // - Native gRPC `+json` (`application/grpc+json`) is buffered and
        //   evaluated message by message in `on_final_request_body`.
        // - Translated gRPC-Web requests (`grpc_web::on_request_received`
        //   relabelled them to `application/grpc*`, while text-mode wire bytes
        //   are still base64 until `transform_request_body`) stay on the
        //   buffered final-hook path rather than running the native prefix peek.
        // - Other native gRPC labels (`application/grpc`, `application/grpc+proto`)
        //   stay unbuffered here so genuine protobuf streams (including bidi
        //   and client-streaming RPCs) do not stall; the proxy inspects a
        //   bounded prefix first (see `sniffs_native_grpc_request_prefix`) and
        //   only buffers when the prefix is not a valid gRPC frame header.
        //
        // Compressed bodies (`content-encoding: gzip|br|…`) ARE buffered: even
        // though they cannot be inspected in `before_proxy`, the guard re-runs
        // inspection in `on_final_request_body` (after any `compression`
        // decompression), and failing closed there requires the buffered body.
        match request_body_scope(ctx.headers.get("content-type").map(String::as_str)) {
            BodyScope::GrpcFramed => is_grpc_web_request(ctx),
            BodyScope::DeclaredJson | BodyScope::Sniffed | BodyScope::GrpcJson => true,
        }
    }

    fn supports_native_grpc_prefix_sniff(&self) -> bool {
        self.requires_request_body
    }

    fn sniffs_native_grpc_request_prefix(&self, ctx: &RequestContext) -> bool {
        self.requires_request_body
            && ctx.method == "POST"
            && !is_grpc_web_request(ctx)
            && request_body_scope(ctx.headers.get("content-type").map(String::as_str))
                == BodyScope::GrpcFramed
    }

    async fn before_proxy(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        // Only validate POST requests (AI APIs are always POST)
        if ctx.method != "POST" {
            return PluginResult::Continue;
        }

        // Classify the scope from the content-type. Read from the `headers`
        // parameter, never `ctx.headers`: when no plugin modifies request
        // headers the handler `std::mem::take()`s them out of `ctx.headers` for
        // this phase.
        //
        // Native gRPC bodies (a native gRPC label, or a `grpc_web`
        // translation) carry length-prefixed wire frames, not a bare JSON
        // document. Under a `+json` subtype every message is a JSON request:
        // the final hook validates the framing and evaluates each message over
        // the exact backend-visible bytes. Other native gRPC labels decide from
        // a bounded prefix so valid protobuf streams pass through without full
        // buffering while non-gRPC bodies are buffered and inspected as JSON
        // (or refused as malformed framing). An untranslated gRPC-Web label
        // (`application/grpc-web-text+json`, etc.) is sniffed, never declared
        // JSON: its frames pass, a bare JSON body under it is evaluated.
        let content_type = headers.get("content-type").map(String::as_str);
        let mut unframed_native_grpc = false;
        let declared_json = match request_body_scope(content_type) {
            BodyScope::GrpcJson => {
                ctx.metadata.insert(
                    self.final_inspection_marker.clone(),
                    MARKER_GRPC_JSON.to_string(),
                );
                return PluginResult::Continue;
            }
            BodyScope::GrpcFramed => {
                if is_grpc_web_request(ctx) {
                    ctx.metadata.insert(
                        self.final_inspection_marker.clone(),
                        MARKER_GRPC_FRAMED.to_string(),
                    );
                    return PluginResult::Continue;
                }
                match ctx.native_grpc_prefix_outcome() {
                    Some(super::NativeGrpcPrefixOutcome::StrictJsonInFirstFrame { is_utf8 }) => {
                        if has_non_identity_content_encoding(headers) {
                            return self.handle_uninspectable_body(
                                ctx,
                                "compressed_body",
                                400,
                                || {
                                    "gRPC request body is compressed and cannot be inspected"
                                        .to_string()
                                },
                            );
                        }
                        let (reason, detail) = if is_utf8 {
                            (
                                "malformed_json",
                                "gRPC request body is a JSON document and cannot be inspected",
                            )
                        } else {
                            (
                                "non_utf8_body",
                                "gRPC request body is a non-UTF-8 JSON document and cannot be inspected",
                            )
                        };
                        return self
                            .handle_uninspectable_body(ctx, reason, 400, || detail.to_string());
                    }
                    Some(super::NativeGrpcPrefixOutcome::UnframedBuffered) => {
                        if has_non_identity_content_encoding(headers) {
                            ctx.metadata.insert(
                                self.final_inspection_marker.clone(),
                                MARKER_GRPC_FRAMED.to_string(),
                            );
                            return PluginResult::Continue;
                        }
                        unframed_native_grpc = true;
                        false
                    }
                    None => {
                        if has_non_identity_content_encoding(headers) {
                            if ctx.metadata.contains_key("request_body_size_bytes") {
                                ctx.metadata.insert(
                                    self.final_inspection_marker.clone(),
                                    MARKER_GRPC_FRAMED.to_string(),
                                );
                                return PluginResult::Continue;
                            }
                            return self.handle_uninspectable_body(
                                ctx,
                                "compressed_body",
                                400,
                                || {
                                    "gRPC request body is compressed and cannot be inspected"
                                        .to_string()
                                },
                            );
                        }
                        return PluginResult::Continue;
                    }
                }
            }
            BodyScope::DeclaredJson => true,
            BodyScope::Sniffed => false,
        };

        // Compressed request bodies cannot be inspected here unless a
        // `compression` plugin normalized them before this phase. Rather than
        // silently pass (which would let a caller gzip the body to bypass every
        // reject-style policy), DEFER: mark the request and re-inspect in
        // `on_final_request_body`, which runs after decompression. If no
        // decompression happened by then, that hook fails closed
        // (`compressed_body`). See the "Compressed request bodies" section in
        // this module's docs. A compressed body that is not labelled JSON
        // cannot be sniffed while it remains encoded, so the final hook sniffs
        // its plaintext instead (see `enforces_final_request_body_policy`).
        if has_non_identity_content_encoding(headers) {
            let scope = if declared_json {
                MARKER_JSON_ADMITTED
            } else {
                MARKER_SNIFFED_BYTES
            };
            ctx.metadata
                .insert(self.final_inspection_marker.clone(), scope.to_string());
            return PluginResult::Continue;
        }

        // Get request body from metadata. A sniffed body is claimed when it may
        // be a JSON document to some decoder (the shared sniff, which also
        // leaves genuine gRPC-Web framing alone); prose, forms, and binary
        // uploads under a non-JSON media type pass through.
        let body = match ctx.metadata.get("request_body") {
            Some(body)
                if !declared_json
                    && !json_sniff::sniffed_body_may_be_json(content_type, body.as_bytes()) =>
            {
                if unframed_native_grpc {
                    return self.handle_uninspectable_body(
                        ctx,
                        "malformed_grpc_frames",
                        400,
                        || {
                            "gRPC request body is not a complete sequence of gRPC frames"
                                .to_string()
                        },
                    );
                }
                return PluginResult::Continue;
            }
            Some(b) if !b.is_empty() => b.as_str(),
            Some(_) => {
                return self.handle_uninspectable_body(ctx, "empty_body", 400, || {
                    "JSON request body is empty and cannot be inspected".to_string()
                });
            }
            None if !declared_json => {
                // A buffered sniffed body that is not valid UTF-8 has no text
                // view here (UTF-16 / UTF-32 JSON, for one). The final hook
                // sees its exact bytes, sniffs them, and holds a possible JSON
                // document to the declared-JSON rules.
                if ctx.metadata.contains_key("request_body_size_bytes") {
                    ctx.metadata.insert(
                        self.final_inspection_marker.clone(),
                        if unframed_native_grpc {
                            MARKER_GRPC_FRAMED.to_string()
                        } else {
                            MARKER_SNIFFED_BYTES.to_string()
                        },
                    );
                }
                return PluginResult::Continue;
            }
            None => {
                // The `non_utf8_body` (400) vs `missing_buffered_body` (500)
                // discrimination relies on the exact contract of
                // `crate::proxy::store_request_body_metadata`: it always records
                // `request_body_size_bytes` for a buffered body but removes
                // `request_body` when the bytes are not valid UTF-8, and sets
                // both for a valid body. Keep this in sync if that helper changes
                // (e.g. lossy UTF-8 decoding) — otherwise a 400 could silently
                // flip to a 500 or vice versa.
                let (reason, status_code, details): (_, _, &'static str) =
                    if ctx.metadata.contains_key("request_body_size_bytes") {
                        (
                            "non_utf8_body",
                            400,
                            "Request body was buffered but is not valid UTF-8 JSON",
                        )
                    } else {
                        // For matching POST JSON requests, body buffering should
                        // always provide metadata before this hook. Missing metadata
                        // indicates an internal plugin runner inconsistency.
                        (
                            "missing_buffered_body",
                            500,
                            "Buffered request body metadata was unavailable for request inspection",
                        )
                    };
                return self
                    .handle_uninspectable_body(ctx, reason, status_code, || details.to_string());
            }
        };

        // The guard reads the body as UTF-8. Under any other declared charset
        // the backend may decode another document from the same bytes (UTF-7
        // text is plain ASCII, so it parses here as something else).
        if json_sniff::declares_unreadable_charset(content_type) {
            return self.handle_unsupported_charset(ctx);
        }

        // Duplicate object member names make the evaluated document and the
        // forwarded bytes two different documents: `serde_json` keeps the LAST
        // value while a first-key-wins backend acts on the first, so a body that
        // passes model/token policy here could still deliver a forbidden value
        // (advisory `GHSA-c78j-5w9p-cpq6`). Screen before evaluating, and reject
        // rather than canonicalize — reject-mode forwards the original bytes.
        if let Some(reason) = ctx.json_scan_memo.ambiguity_str(body) {
            return self
                .handle_uninspectable_body(ctx, "ambiguous_json", 400, || reason.to_string());
        }

        // Parse JSON
        let mut json: Value = match serde_json::from_str(body) {
            Ok(v) => v,
            Err(err) => {
                return self.handle_uninspectable_body(ctx, "malformed_json", 400, || {
                    format!("Malformed JSON request body cannot be inspected: {err}")
                });
            }
        };

        // The checks below read exact member names, while some backends accept
        // `Messages` as `messages`, and let a template argument take the place
        // of a member. Such a body is ambiguous too.
        if let Some(reason) = request_conflict(&json) {
            return self
                .handle_uninspectable_body(ctx, "ambiguous_json", 400, || reason.to_string());
        }

        // Run all validation checks
        let route = self.request_route(&ctx.path);
        if let Err(rejection) = self.validate(&json, &route) {
            return policy_reject(ctx, rejection, "before_proxy");
        }

        // Eagerly apply max_tokens transformations so downstream plugins
        // (e.g. ai_federation) see the modified body if they short-circuit
        // before the transform_request_body phase runs.
        let mutation = self.apply_token_mutations(&mut json, &route);
        let unchanged_validated_digest = if !mutation.modified()
            && check_request_documents(&json, |request| self.validate_final_caps(request, &route))
                .is_ok()
        {
            Some(request_guard_body_digest(&ctx.path, body.as_bytes()))
        } else {
            None
        };
        if mutation.modified()
            && let Ok(new_body) = serde_json::to_string(&json)
        {
            ctx.metadata.insert("request_body".to_string(), new_body);
        }
        record_token_mutation(ctx, mutation);

        // This instance accepted the original JSON POST. Carry that scope into
        // the final hook so later body/header transforms cannot create a policy
        // violation after admission.
        ctx.metadata.insert(
            self.final_inspection_marker.clone(),
            MARKER_JSON_ADMITTED.to_string(),
        );
        if let Some(digest) = unchanged_validated_digest {
            ctx.plugin_state_mut()
                .ai_request_guard_validated_hashes
                .insert(self.instance_id, digest);
        }

        PluginResult::Continue
    }

    fn needs_final_request_body_context(&self) -> bool {
        // The final-body hook records uninspectable-body bookkeeping in
        // `ctx.metadata` and consumes the per-instance scope marker, so it needs
        // the real mutable context, not the no-op default wrapper.
        self.requires_request_body
    }

    /// Claim a still-encoded body whose label does not declare JSON, so the
    /// shared representation gate decodes it before the hook below sniffs it,
    /// or refuses the request when it cannot. A still-encoded body under a JSON
    /// label is refused by that hook itself, and a guard configured to let
    /// uninspectable bodies through refuses nothing and claims nothing.
    fn enforces_final_request_body_policy(
        &self,
        ctx: &RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> bool {
        self.fail_on_uninspectable_body
            && !body.is_empty()
            && has_non_identity_content_encoding(headers)
            && ctx
                .metadata
                .get(&self.final_inspection_marker)
                .is_some_and(|scope| scope == MARKER_SNIFFED_BYTES)
    }

    /// Inspect the final backend-visible body after all `transform_request_body`
    /// hooks (including request transformers and decompression) have run.
    ///
    /// `before_proxy` records this instance's JSON POST scope before validating
    /// an ordinary body or deferring a compressed one. This hook then closes both
    /// post-transform gaps:
    ///
    /// - If the marker is absent, the request was outside this guard's scope,
    ///   unless the final label is a native gRPC `+json` label written after
    ///   `before_proxy` (inspected as one).
    /// - If `Content-Encoding` is still non-identity, decompression did not
    ///   happen (no `compression` plugin, or it could not decode the body): the
    ///   body is still compressed and uninspectable — fail closed via
    ///   `fail_on_uninspectable_body` (reason `compressed_body`). Under a label
    ///   that does not declare JSON, the plaintext the representation gate
    ///   decoded is inspected instead.
    /// - Otherwise the body is plaintext JSON: screen it for duplicate members,
    ///   then parse and validate the final representation, rejecting policy
    ///   violations introduced by later body transforms. Clamp/default controls
    ///   fail closed if a later transform undoes them because this hook cannot
    ///   replace body bytes.
    ///
    async fn on_final_request_body_with_context(
        &self,
        ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        // Only act on requests THIS instance admitted into scope. The marker is
        // instance-specific, so co-located guard instances cannot consume each
        // other's final validation work. A final native gRPC label written
        // after `before_proxy` (for example by a `request_transformer` header
        // rule) is also inspected: `+json` always validates frames and
        // evaluates each message, and other native gRPC labels require valid
        // gRPC frames unless an earlier JSON or `+json` scope already applies.
        let staged = ctx.metadata.remove(&self.final_inspection_marker);
        let final_scope = (ctx.method == "POST")
            .then(|| request_body_scope(headers.get("content-type").map(String::as_str)));
        let scope = match (final_scope, staged.as_deref()) {
            (Some(BodyScope::GrpcJson), _) => MARKER_GRPC_JSON,
            (Some(BodyScope::GrpcFramed), Some(MARKER_JSON_ADMITTED)) => MARKER_JSON_ADMITTED,
            (Some(BodyScope::GrpcFramed), Some(MARKER_GRPC_JSON)) => MARKER_GRPC_JSON,
            (Some(BodyScope::GrpcFramed), Some(MARKER_SNIFFED_BYTES)) => MARKER_SNIFFED_BYTES,
            (Some(BodyScope::GrpcFramed), _) => MARKER_GRPC_FRAMED,
            (_, Some(scope)) => scope,
            (_, None) => return PluginResult::Continue,
        };

        // The marker can only be set by `before_proxy` on a POST. Keep the method
        // check defensive for direct hook callers and future runner changes.
        if ctx.method != "POST" {
            return PluginResult::Continue;
        }

        let decoded_view = if scope == MARKER_SNIFFED_BYTES {
            ctx.inspectable_final_request_body_owned()
        } else {
            None
        };
        let still_encoded = decoded_view.is_none() && has_non_identity_content_encoding(headers);
        let body: &[u8] = decoded_view.as_deref().unwrap_or(body);
        let content_type = headers.get("content-type").map(String::as_str);

        let sniffed_bytes = match scope {
            MARKER_GRPC_JSON => return self.inspect_final_grpc_json_body(ctx, headers, body),
            MARKER_GRPC_FRAMED => return self.inspect_final_grpc_framed_body(ctx, headers, body),
            // `before_proxy` had no text view of this sniffed body. Judge its
            // exact bytes now: anything that may be a JSON document is held to
            // the declared-JSON rules below; anything else is not in scope.
            // Bytes that are still encoded cannot be sniffed. The gate decodes
            // them for an enforcing guard or refuses the request, so only a
            // compatibility-mode one, which claims nothing, meets them here:
            // nothing says they are JSON, and they are left alone.
            MARKER_SNIFFED_BYTES => {
                let in_scope = if still_encoded {
                    self.fail_on_uninspectable_body
                } else {
                    json_sniff::sniffed_body_may_be_json(content_type, body)
                };
                if !in_scope {
                    return PluginResult::Continue;
                }
                true
            }
            _ => false,
        };

        // If the body is still encoded, nothing decompressed it. It cannot be
        // inspected — fail closed (or pass through in compatibility mode). This
        // is the deliberate-bypass case: a caller that gzipped the body to skip
        // policy on a proxy without `compression`.
        if still_encoded {
            return self.handle_uninspectable_body(ctx, "compressed_body", 400, || {
                "Request body is still compressed after request transforms and cannot be inspected"
                    .to_string()
            });
        }

        // A decompressed-to-empty (or never-populated) body cannot be inspected.
        if body.is_empty() {
            return self.handle_uninspectable_body(ctx, "empty_body", 400, || {
                "Request body is empty after request transforms and cannot be inspected".to_string()
            });
        }

        // Checked before the fast path below: a header rule may have changed the
        // declared charset of a body whose bytes did not change.
        if json_sniff::declares_unreadable_charset(content_type) {
            return self.handle_unsupported_charset(ctx);
        }

        // Fast path: if `before_proxy` already validated these exact `(path, body)`
        // bytes without requiring any token mutation, skip the duplicate
        // duplicate-key scan, JSON DOM parse, and policy walk.
        if let Some(expected) = ctx.plugin_state_opt_mut().and_then(|state| {
            state
                .ai_request_guard_validated_hashes
                .remove(&self.instance_id)
        }) && expected == request_guard_body_digest(&ctx.path, body)
        {
            return PluginResult::Continue;
        }

        // The backend receives exactly these bytes, so they must be one
        // unambiguous document (see the matching screen in `before_proxy`).
        if let Some(reason) = ctx.json_scan_memo.ambiguity(body) {
            return self
                .handle_uninspectable_body(ctx, "ambiguous_json", 400, || reason.to_string());
        }

        // The body was decompressed (or was never really compressed). Parse and
        // run the full reject-style policy set.
        let json: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) if sniffed_bytes && std::str::from_utf8(body).is_err() => {
                return self.handle_uninspectable_body(ctx, "non_utf8_body", 400, || {
                    "Request body may be a JSON document but is not valid UTF-8".to_string()
                });
            }
            Err(err) => {
                return self.handle_uninspectable_body(ctx, "malformed_json", 400, || {
                    format!("Malformed JSON request body cannot be inspected: {err}")
                });
            }
        };
        if let Some(reason) = request_conflict(&json) {
            return self
                .handle_uninspectable_body(ctx, "ambiguous_json", 400, || reason.to_string());
        }

        let route = self.request_route(&ctx.path);
        if let Err(rejection) = self.validate_final_body(&json, &route) {
            return policy_reject(ctx, rejection, "final_request_body");
        }

        PluginResult::Continue
    }

    async fn transform_request_body_with_context(
        &self,
        ctx: &mut RequestContext,
        body: &[u8],
        content_type: Option<&str>,
        _request_headers: &std::collections::HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        if ctx.method != "POST" {
            return None;
        }
        // A request this instance admitted as one JSON document (its scope
        // marker says so, including a sniffed non-JSON-labelled body) is
        // rewritten whatever its current label; otherwise only a
        // JSON-labelled, non-framed body is. A native gRPC `+json` body is
        // never rewritten: its frames are validated, not re-encoded.
        let in_scope = ctx
            .metadata
            .get(&self.final_inspection_marker)
            .is_some_and(|scope| scope == MARKER_JSON_ADMITTED)
            || content_type.is_some_and(|content_type| {
                is_json_content_type(content_type) && !is_framed_grpc_content_type(content_type)
            });
        if !in_scope {
            return None;
        }
        self.transform_scoped_json_body(ctx, body)
    }

    async fn transform_request_body(
        &self,
        _body: &[u8],
        _content_type: Option<&str>,
        _request_headers: &std::collections::HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        // Methodless runners cannot prove the documented JSON POST scope. The
        // normal H1/H2/H3 paths provide RequestContext and use the override above;
        // unsupported context-free paths must leave the body unchanged.
        None
    }
}

#[inline]
fn is_grpc_web_request(ctx: &RequestContext) -> bool {
    super::grpc_web::request_is_grpc_web_translated(ctx) || ctx.request_is_grpc_web()
}

fn request_guard_body_digest(path: &str, body: &[u8]) -> [u8; 32] {
    let mut hasher = crate::fips::approved::Sha256::new();
    hasher.update((path.len() as u64).to_le_bytes());
    hasher.update(path.as_bytes());
    hasher.update(body);
    hasher.finalize()
}

fn optional_string<'a>(config: &'a Value, field: &'static str) -> Result<Option<&'a str>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    value
        .as_str()
        .map(Some)
        .ok_or_else(|| format!("ai_request_guard: `{field}` must be a string"))
}

fn optional_u64(config: &Value, field: &'static str) -> Result<Option<u64>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    value
        .as_u64()
        .map(Some)
        .ok_or_else(|| format!("ai_request_guard: `{field}` must be an unsigned integer"))
}

fn optional_bool(config: &Value, field: &'static str) -> Result<Option<bool>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    value
        .as_bool()
        .map(Some)
        .ok_or_else(|| format!("ai_request_guard: `{field}` must be a boolean"))
}

fn optional_string_vec(config: &Value, field: &'static str) -> Result<Option<Vec<String>>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    let Some(values) = value.as_array() else {
        return Err(format!("ai_request_guard: `{field}` must be an array"));
    };
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let Some(value) = value.as_str() else {
            return Err(format!(
                "ai_request_guard: `{field}` must contain only strings"
            ));
        };
        out.push(value.to_string());
    }
    Ok(Some(out))
}

fn optional_lowercase_set(
    config: &Value,
    field: &'static str,
) -> Result<Option<HashSet<String>>, String> {
    optional_string_vec(config, field)
        .map(|values| values.map(|values| values.into_iter().map(|s| s.to_lowercase()).collect()))
}
