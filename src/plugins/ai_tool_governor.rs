//! AI Tool Governor Plugin
//!
//! Deterministic allow/deny/approval policy for AI **tool / function calls** —
//! the concrete actions an agent asks a client runtime (or an upstream
//! agent/tool) to execute: file writes, ticket creation, deploys, DB queries,
//! code execution, account changes.
//!
//! This complements `ai_semantic_firewall` (which catches *intent* with
//! semantic policy) by enforcing deterministic policy on **tool names,
//! arguments, JSON Schema, regexes, caller identity, proxy, and model/provider
//! metadata**. It does not try to prove intent — every decision is a
//! deterministic function of the request/response bytes plus an optional
//! out-of-band approval webhook.
//!
//! Inspection surfaces (each independently toggled under `inspect`):
//! - **request tool definitions**: the tool definitions the client exposes to
//!   the model — OpenAI `tools[].function.name`, `tools[].custom.name` and
//!   `functions[].name`, OpenAI Responses and Anthropic `tools[].name`, the tools
//!   of a namespace and of a replayed listing, Google
//!   `tools[].functionDeclarations[].name` and the members of its built-in tools
//!   (`tools[].googleSearch`), and Bedrock `toolConfig.tools[].toolSpec.name` and
//!   `systemTool.name` (reject/dry-run disallowed tools). An entry with several
//!   shapes is checked under the name of each. A definition entry no known shape
//!   can name is ungovernable.
//! - **buffered response tool calls**: OpenAI `choices[].message.tool_calls[]`
//!   and the legacy `choices[].message.function_call`, OpenAI Responses
//!   `output[]` `function_call` and `custom_tool_call` items, Anthropic
//!   `content[]` `tool_use` blocks
//!   and the `server_tool_use` / `mcp_tool_use` blocks of a tool Anthropic runs,
//!   Google `candidates[].content.parts[].functionCall`, Cohere v2
//!   `message.tool_calls[]`, and Bedrock Converse
//!   `output.message.content[].toolUse` on non-streaming responses.
//! - **streaming response tool calls**: OpenAI SSE `choices[].delta.tool_calls`
//!   and legacy `choices[].delta.function_call` (the `functions` API's one
//!   implicit call per choice) deltas, Anthropic `content_block_start` /
//!   `content_block_delta` (`input_json_delta`) blocks, Cohere v2
//!   `tool-call-start` / `tool-call-delta` events, Google
//!   `candidates[].content.parts[].functionCall` chunks, and OpenAI Responses
//!   `response.output_item.added` / `response.function_call_arguments.delta` /
//!   `response.custom_tool_call_input.delta`
//!   events (whose `.done` / `response.completed` restatements must match the
//!   accumulated call exactly), accumulated across
//!   split frames; tool-call frames are HELD until
//!   the call is complete and policy/approval clears it, then released — or the
//!   stream is terminated with an SSE error event, never leaking the held call.
//!   Duplicate indexes in one frame or conflicting call ids for one slot are
//!   ungovernable (fail closed in enforce) on both live and buffered SSE paths.
//!   JSON null for a streamed `tool_calls[].id` is treated as omitted.
//! - **MCP `tools/call`** and **A2A JSON-RPC methods** (optional, off by
//!   default): direct JSON-RPC body parsing on the request path. Omitted MCP
//!   `params.arguments` normalize to `{}`; provider response argument omissions
//!   are not coerced.
//!
//! Actions per tool: `allow`, `deny`, `redact_args`, `require_approval`,
//! `dry_run`. `tools` keys are exact names or `*` globs (an exact key always
//! wins; among globs the most specific wins), and a policy may be scoped to
//! mapped Consumers or their ACL groups (`allowed_*` / `denied_*`). In `mode: dry_run` the plugin evaluates and emits metadata but
//! never rejects. In `mode: enforce` it fails closed when a configured policy
//! or the approval endpoint cannot be evaluated, unless the approval
//! `fail_on_error` says `warn`/`allow`. Enforce mode also fails closed on
//! governed bodies it cannot inspect: `Content-Encoding`d, oversized
//! (> [`MAX_PARSE_BYTES`]), non-UTF-8, declared in another charset, or
//! unparseable JSON request bodies when request inspection is on; oversized
//! JSON response bodies; and streaming holds past [`MAX_STREAM_HOLD_BYTES`].
//!
//! The request `Content-Type` does not decide whether a body is governed. A
//! JSON label declares one; under any other label, or none, the shared sniff
//! (`utils::json_sniff`) decides from the bytes, and a body that may be a JSON
//! document is governed exactly like a declared one. Forms, prose, uploads and
//! gRPC frames are released.
//!
//! A buffered response body that yields NO extractable call while still
//! carrying a live tool-call marker (see [`body_carries_tool_call_marker`]) is
//! treated as ungovernable: the shape was present but unreadable, so
//! `calls.is_empty()` is an extraction failure and not proof the body carries
//! no tool call. `enforce` fails closed and `dry_run` records the fixed
//! `unrecognized_tool_call_shape` observation. That is the
//! `unknown_shape_action: "deny"` default; the documented opt-out
//! `unknown_shape_action: "allow"` forwards instead and STILL records the
//! observation, so an unreadable tool-call shape is never silently permitted.
//! Bodies with no tool surface at all (ordinary REST JSON on a shared proxy,
//! embeddings/moderations payloads, content-only completions) are out of scope
//! in both settings.
//!
//! A stream need not be SSE. Newline-delimited JSON (the Ollama API, which
//! streams by default) and one JSON array of frames (Gemini
//! `streamGenerateContent` without `alt=sse`) are governed record by record
//! under either response setting, whether or not the request asked for a
//! stream. They are delivered whole and cannot be rewritten, so a `redact_args`
//! match fails closed, as does a record stream that cannot be read to its end.
//!
//! Request and response policy is evaluated in `before_proxy` / `on_response_body`
//! and then re-evaluated on the FINAL backend-/client-visible body in
//! `on_final_request_body` / `on_final_response_body`, because `request_transformer`
//! (3000) and `response_transformer` (4000) run body rules afterward. An unchanged
//! body (matched by hash) is not governed twice; a body a later transform rewrote
//! into a denied `tools/call`, a disallowed `tools[]` definition, or an injected
//! `choices[].message.tool_calls[]` is fail-closed before dispatch/delivery. When
//! a later transform (e.g. the `compression` plugin) encoded the final response,
//! the re-check decompresses the gateway's own `gzip`/`br`/`zstd` encoding FIRST and
//! applies the JSON-shape/content-type gates to the decoded bytes, so an
//! injected-then-compressed (and possibly `Content-Type`-relabeled) tool call
//! cannot slip through. Already-governed calls are skipped by a
//! correlation-aware identity (consumer/proxy/model/provider + name + args)
//! with multiset counts, so a transform that changes an approval-relevant
//! field or duplicates an approved call is re-evaluated while unchanged (and
//! this plugin's own redacted) calls are not re-approved. Redaction
//! is unavailable on these re-check paths (no request-body transform, and the
//! response redaction transform already ran), so a `redact_args` match there
//! fails closed instead of forwarding the secret. On a governed request,
//! ambiguously labeled 2xx responses (missing or non-JSON `Content-Type`,
//! except framed gRPC) stay buffered for inspection rather than being
//! released to the streaming path — deliberate FailClosed posture. A
//! `text/event-stream` label is released to the streaming path ONLY when
//! streaming inspection is enabled (a live SSE inspector will attach);
//! otherwise it stays buffered so buffered-SSE governance covers real SSE and
//! the JSON-shape fallback catches Chat Completions JSON a transform
//! relabeled as SSE. Buffered SSE bodies that carry a `Content-Encoding` are
//! DECODED first (the same gzip/br/zstd decode as the final re-check) so the
//! governed hash and extracted calls always reflect the plaintext frames; an
//! encoded governed 2xx that cannot be decoded for inspection (unsupported
//! encoding, corrupt bytes, or decoded output past the cap) fails closed in
//! enforce mode regardless of how its `Content-Type` was relabeled.
//!
//! Non-goals (MVP): it does not execute tools, manage MCP sessions, replace
//! `mcp_gateway`/A2A routing, or implement an approval UI. When composed with
//! `mcp_gateway` aggregate routing, policy keys remain the public namespaced
//! tool names: a gateway-authenticated public→upstream rewrite is remapped for
//! the final-body recheck only when the final wire name exactly matches that
//! trusted upstream alias; final arguments are still re-evaluated, and any
//! unrelated name change fails closed.

use crate::config::config_pattern;
use crate::plugins::utils::log_sampling::warn_sampled;

use async_trait::async_trait;
use bytes::Bytes;
use dashmap::DashMap;
use regex::Regex;
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tracing::debug;
use url::Url;

use crate::config::types::Consumer;
use crate::fips::approved::Sha256;

use crate::util::json_dup_keys;
use crate::util::unknown_keys::reject_unknown_keys;

use super::utils::ai_message_shapes::for_each_request_document;
use super::utils::ai_providers::{detect_response_provider, detect_sse_provider};
use super::utils::ai_request_schemas::{
    NestedTool, ReplayedTools, SYSTEM_TOOL, ToolList, built_in_tools, is_cache_point, nested_tools,
    replaces_request_members, replayed_tool_lists, tool_lists,
};
use super::utils::ai_response_shapes::{
    is_json_record_stream, is_json_records_media_type, is_responses_event, looks_like_json,
    parse_json_records, stream_frame_array, strip_json_bom,
};
use super::utils::ai_usage_stream::is_aws_event_stream_content_type;
use super::utils::body_transform::{is_event_stream_content_type, is_json_content_type};
use super::utils::json_escape::escape_json_string;
use super::utils::json_member_case::request_case_conflict;
use super::utils::json_sniff;
use super::utils::mcp_jsonrpc;
use super::utils::plugin_secret_env::{resolve_plugin_secret_env, validate_plugin_secret_env_name};
use super::utils::response_body::read_response_body_bounded;
use super::utils::socket_host::is_loopback_ip_literal_endpoint;
use super::utils::sse::{
    encode_sse_error_event, is_sse_request, sse_event_on_fresh_line, sse_lines,
};
use super::{
    Plugin, PluginHttpClient, PluginResult, RequestContext, ResponseStreamAction,
    ResponseStreamInspector, allocate_response_stream_handoff_id,
};

/// Accepted top-level configuration keys. Nested free-form maps (`tools` tool
/// names, `json_schema` contents) are intentionally open and are not listed
/// here — only the fixed-shape object that owns those maps is closed.
pub const AI_TOOL_GOVERNOR_CONFIG_KEYS: &[&str] = &[
    "enabled",
    "mode",
    "default_action",
    "unknown_shape_action",
    "inspect",
    "tools",
    "approval",
    "response",
    "observability",
];

/// Accepted `inspect` object keys.
pub const AI_TOOL_GOVERNOR_INSPECT_KEYS: &[&str] = &[
    "request_tool_definitions",
    "response_tool_calls",
    "streaming_response_tool_calls",
    "mcp_tool_calls",
    "a2a_methods",
];

/// Accepted per-tool policy object keys. Tool names themselves remain a
/// free-form map under `tools`.
pub const AI_TOOL_GOVERNOR_TOOL_POLICY_KEYS: &[&str] = &[
    "action",
    "risk",
    "max_arg_bytes",
    "required_args",
    "blocked_arg_patterns",
    "json_schema",
    "allowed_consumers",
    "denied_consumers",
    "allowed_groups",
    "denied_groups",
];

/// Accepted blocked-argument pattern entry keys.
pub const AI_TOOL_GOVERNOR_BLOCKED_PATTERN_KEYS: &[&str] = &["name", "regex"];

/// Accepted `approval` object keys.
pub const AI_TOOL_GOVERNOR_APPROVAL_KEYS: &[&str] = &[
    "endpoint_url",
    "timeout_ms",
    "cache_ttl_seconds",
    "fail_on_error",
    "include_arguments",
    "headers",
    "allow_plaintext",
];

/// Accepted `response` object keys.
pub const AI_TOOL_GOVERNOR_RESPONSE_KEYS: &[&str] = &[
    "deny_status_code",
    "redaction_placeholder",
    "streaming_deny_event",
];

/// Accepted `observability` object keys.
pub const AI_TOOL_GOVERNOR_OBSERVABILITY_KEYS: &[&str] =
    &["emit_metadata", "hash_arguments", "max_argument_log_bytes"];

/// Default status for deterministic policy denials. Operational failures where
/// a governed body cannot be inspected remain `502 Bad Gateway`.
const DEFAULT_DENY_STATUS: u16 = 403;
const UNINSPECTABLE_STATUS: u16 = 502;
/// Default redaction placeholder template (`{name}` → matched-pattern name).
const DEFAULT_REDACTION_PLACEHOLDER: &str = "[REDACTED_TOOL_ARG:{name}]";
/// Default approval webhook timeout.
const DEFAULT_APPROVAL_TIMEOUT_MS: u64 = 1500;
/// Default approval cache TTL.
const DEFAULT_APPROVAL_CACHE_TTL_S: u64 = 300;
/// Approval responses contain only a decision and optional ID. Bound the
/// out-of-band response so a compromised service cannot exhaust gateway memory.
const MAX_APPROVAL_RESPONSE_BYTES: usize = 64 * 1024;
/// Maximum approval cache TTL. Larger values risk overflowing `Instant`
/// arithmetic on some platforms and keep stale approvals alive too long.
const MAX_APPROVAL_CACHE_TTL_S: u64 = 30 * 24 * 60 * 60;
/// Upper bound on a single approval webhook timeout. Without a ceiling,
/// `timeout_ms × call_count` can pin a proxy task for arbitrarily long.
const MAX_APPROVAL_TIMEOUT_MS: u64 = 30_000;
/// Hard ceiling on cumulative approval wait for one governed batch, including
/// sequential webhook calls. Client cancellation still drops the awaiting
/// future (and therefore the in-flight reqwest call) immediately.
const MAX_APPROVAL_BATCH_DEADLINE: Duration = Duration::from_secs(30);
/// Maximum concrete tool calls governed in one request, response, or SSE
/// batch. Attacker-selected unique argument sets cannot otherwise force an
/// unbounded approval fan-out within the 4 MiB parse window.
const MAX_GOVERNABLE_CALLS: usize = 64;
/// Maximum approval webhook calls one governed batch keeps in flight at once.
/// Parallel tool calls are the normal multi-tool shape, so resolving them one
/// after another would add `N × webhook RTT`; this bounds the concurrent
/// fan-out instead. Once an enforce-mode block is observed no further call is
/// started, and every call still shares the whole-batch deadline.
const MAX_CONCURRENT_APPROVALS: usize = 8;
/// Maximum `tools` keys that contain a `*` wildcard. Glob keys are matched in
/// order for every call that misses the exact-name index, so their count is
/// bounded independently of exact keys.
const MAX_TOOL_GLOB_KEYS: usize = 256;
/// Maximum length of one glob `tools` key, in UTF-8 bytes.
const MAX_TOOL_GLOB_KEY_BYTES: usize = 256;
/// Maximum entries in one per-tool identity list (`allowed_consumers`, …).
const MAX_CALLER_SCOPE_ENTRIES: usize = 256;
/// Maximum length of one identity-list entry, in UTF-8 bytes.
const MAX_CALLER_SCOPE_ENTRY_BYTES: usize = 512;
/// Maximum `approval.headers` entries.
const MAX_APPROVAL_HEADERS: usize = 32;
/// Maximum `approval.headers` value length, in UTF-8 bytes.
const MAX_APPROVAL_HEADER_VALUE_BYTES: usize = 8192;
/// Diagnostic label for `approval.headers` secret references. Never carries the
/// referenced name or its value.
const APPROVAL_HEADERS_FIELD: &str = "ai_tool_governor: `approval.headers`";
/// Header names the approval request owns itself: framing, connection control,
/// the JSON body type, and the routing authority.
const RESERVED_APPROVAL_HEADERS: &[&str] = &[
    "content-type",
    "content-length",
    "host",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
];
/// Maximum `blocked_arg_patterns` entries per tool. Each pattern runs
/// `replace_all` over the prior result during `redact_args`.
const MAX_BLOCKED_ARG_PATTERNS: usize = 32;
/// Maximum `response.redaction_placeholder` template length in UTF-8 bytes.
/// OpenAPI `maxLength: 256` counts Unicode scalar values; runtime admission is
/// intentionally stricter and counts encoded bytes.
const MAX_REDACTION_PLACEHOLDER_BYTES: usize = 256;
/// Maximum `blocked_arg_patterns[].name` length in UTF-8 bytes. Pattern names
/// are substituted into `redaction_placeholder` `{name}` and must stay bounded
/// independently of regex count/pattern constraints. OpenAPI `maxLength: 256`
/// counts Unicode characters; runtime admission counts UTF-8 bytes.
const MAX_BLOCKED_ARG_PATTERN_NAME_BYTES: usize = 256;
/// Upper bound on the body size this plugin will parse for tool calls, so an
/// oversized (already-buffered) body cannot spend unbounded CPU in serde. In
/// `enforce` mode a governed body past this limit is REJECTED (fail closed —
/// padding a request/response past the parse limit must not smuggle a governed
/// call past policy); in `dry_run` it is forwarded uninspected. The same cap
/// bounds redacted argument / response growth so zero-width patterns cannot
/// amplify past the inspectable window.
const MAX_PARSE_BYTES: usize = 4 * 1024 * 1024;

/// Fixed reason for a governed request body whose objects carry duplicate
/// member names (advisory `GHSA-c78j-5w9p-cpq6`). `serde_json` keeps the LAST
/// value while a first-key-wins backend acts on the first, so the tool name or
/// arguments this plugin evaluated need not be the ones the backend executes.
/// This plugin forwards the original bytes, so ambiguity is refused rather than
/// canonicalized.
const AMBIGUOUS_REQUEST_JSON: &str =
    "request body contains duplicate JSON object member names and cannot be governed unambiguously";
/// The same for a member name in another letter case. This plugin reads exact
/// names, while some backends accept `Tools` or `Method` as well.
const AMBIGUOUS_REQUEST_MEMBER_CASE: &str = "request body spells a JSON object member name in another letter case and cannot be governed unambiguously";
/// The same for a template argument that takes the place of the tools, the
/// messages or the template. A backend then shows the model other definitions
/// than the ones this plugin read.
const REPLACED_REQUEST_MEMBER: &str = "request body replaces its messages, tools or chat template with a template argument and cannot be governed unambiguously";
/// Fixed reason for a governed request body whose `Content-Type` declares a
/// character encoding other than UTF-8. The backend may decode the same bytes
/// into another document than the one this plugin would govern.
const UNREADABLE_REQUEST_CHARSET: &str =
    "request body declares a charset other than UTF-8 and cannot be inspected";
/// Response-side counterpart of [`AMBIGUOUS_REQUEST_JSON`].
const AMBIGUOUS_RESPONSE_JSON: &str = "response body contains duplicate JSON object member names and cannot be governed unambiguously";
/// A governed tool call whose `arguments` JSON STRING carries duplicate member
/// names. The enclosing document scan cannot see inside a JSON string, so the
/// string content gets its own screen and an ambiguous one makes the call
/// ungovernable — the same posture as a non-string `function.arguments`.
const AMBIGUOUS_TOOL_ARGUMENTS: &str =
    "tool call arguments contain duplicate JSON object member names and cannot be policy-checked";
/// Fixed-cardinality transaction-log label for duplicate-key ambiguity under
/// global `mode: dry_run`. Never echoes body, key, argument, tool, or
/// backend-controlled bytes; repeated ambiguous events reuse this same value.
const AMBIGUITY_OBSERVATION_REASON: &str = "ambiguous_json";
/// Fixed reason for a body that carries a live tool-call marker but yielded no
/// extractable call. The governor cannot prove the body carries no tool call,
/// so it is ungovernable rather than an allow.
const UNRECOGNIZED_RESPONSE_SHAPE: &str =
    "response body carries a tool-call shape this plugin cannot read and cannot be policy-checked";
/// Fixed-cardinality transaction-log label for [`UNRECOGNIZED_RESPONSE_SHAPE`].
/// Never echoes body, provider, model, tool, or backend-controlled bytes.
const UNRECOGNIZED_SHAPE_OBSERVATION: &str = "unrecognized_tool_call_shape";
/// Fixed reason for a governed response that is a complete, well-formed JSON
/// document (the bounded scanner validated it end to end) which `serde_json`
/// still refuses to materialize — nesting past its 128-level recursion limit,
/// or a number outside its range. Other parsers read such a document, so a
/// tool call inside it was never evaluated: uninspectable, not "no calls".
/// Malformed bytes keep the documented forward-on-parse-failure posture.
const UNMATERIALIZABLE_RESPONSE_JSON: &str = "response body is well-formed JSON that exceeds the inspection parser's nesting or numeric limits and cannot be policy-checked";
/// Fixed reason for a stream of JSON records (newline-delimited JSON) part of
/// which is not a JSON document: a client that skips what it cannot parse still
/// acts on the rest.
const UNREADABLE_RESPONSE_RECORDS: &str = "response body is a stream of JSON records that cannot be read in full and cannot be policy-checked";
/// Metadata key for [`AMBIGUITY_OBSERVATION_REASON`]. Kept separate from
/// `decision` so dry-run can record the observation as `decision=dry_run`
/// without claiming enforcement via `decision=deny`.
const UNINSPECTABLE_REASON_KEY: &str = "ai_tool_governor.uninspectable_reason";
/// Upper bound on bytes the streaming inspector may retain (held tool-call
/// frames plus the partial-event carry buffer). A backend that streams
/// never-finishing tool-call deltas cannot grow gateway memory past this: on
/// overflow the stream is terminated in `enforce` mode (fail closed) or
/// released uninspected in `dry_run` (never disrupt traffic).
const MAX_STREAM_HOLD_BYTES: usize = MAX_PARSE_BYTES;
/// Maximum distinct values retained in one comma-delimited observation ledger
/// (`tool_names`, `policy_ids`, `approval_id`, `arguments_hashes`,
/// `redacted_tools`).
///
/// The ledger spans EVERY batch of one request or response stream: per-batch
/// state resets at each release boundary, but the metadata slot lives until the
/// stream terminates. Without a ceiling a backend that keeps emitting batches
/// of distinct tool names grows gateway memory for the life of the stream, and
/// the documented `0` (unlimited) response-byte policy means no wire-byte
/// ceiling can serve as this bound. Matches [`MAX_GOVERNABLE_CALLS`] so one
/// well-formed batch is never truncated.
const MAX_METADATA_LEDGER_ENTRIES: usize = 64;
/// Maximum UTF-8 bytes one observation ledger may hold, delimiters included.
/// Sized so a full [`MAX_GOVERNABLE_CALLS`] batch of SHA-256 hex hashes fits.
const MAX_METADATA_LEDGER_BYTES: usize = 8192;
/// Maximum UTF-8 bytes retained from a single observation value. Tool names
/// arrive from the governed payload and carry no length bound of their own, so
/// a longer value is stored as its bounded prefix plus
/// [`METADATA_VALUE_TRUNCATION_MARKER`] rather than whole.
const MAX_METADATA_VALUE_BYTES: usize = 256;
/// Appended to a value shortened at [`MAX_METADATA_VALUE_BYTES`] so a consumer
/// can tell a truncated observation from a genuinely short one. Never a comma:
/// the ledger delimiter must stay unambiguous.
pub(crate) const METADATA_VALUE_TRUNCATION_MARKER: &str = "…";
/// Stands in a ledger for a value that contains the comma delimiter. A reader
/// would take the parts of such a value for several values.
const METADATA_VALUE_WITH_COMMA: &str = "[WITHHELD:comma]";
/// Count of distinct observation values dropped after a ledger reached
/// [`MAX_METADATA_LEDGER_ENTRIES`] or [`MAX_METADATA_LEDGER_BYTES`]. Written
/// only when something was actually dropped, so ordinary traffic carries no
/// extra metadata key.
const OBSERVATIONS_OMITTED_KEY: &str = "ai_tool_governor.observations_omitted";
/// Upper bound on cached approval decisions. At capacity, expired entries are
/// purged; if the cache is still full of live decisions, new decisions are
/// simply not cached (costing an extra webhook call later, never memory).
const MAX_APPROVAL_CACHE_ENTRIES: usize = 4096;
/// Request-path metadata marker: this plugin detected `"stream": true` in the
/// request body (or could not rule it out for an uninspectable body). It feeds
/// `request_is_streaming` (SSE vs buffered response routing) and the scoped
/// `forces_reqwest_dispatch` preference; the SSE stream inspector itself runs
/// on every dispatch arm (reqwest, direct HTTP/2, native HTTP/3).
pub(crate) const STREAM_REQUESTED_KEY: &str = "ai_tool_governor.stream_requested";
pub(crate) const STREAM_MODEL_KEY: &str = "ai_tool_governor.stream_model";
// Internal correlation state (the governed-body hashes and the per-call
// identity multiset) lives on NON-SERIALIZED `RequestContext` fields
// (`ai_tool_governor_request_hashes` / `ai_tool_governor_response_hashes` /
// `ai_tool_governor_call_hashes` / `ai_tool_governor_redaction_memos`), NOT in
// `ctx.metadata`. The maps are keyed by a process-unique plugin-instance ID so
// multiple governors on one proxy never consume each other's dedup state. The
// `on_final_request_body` / `on_final_response_body` re-checks read them so an
// unchanged body is not governed twice (avoids duplicate approval webhooks)
// while a body a later `request_transformer` / `response_transformer` rewrote
// is re-evaluated against the same policy. They are DERIVED FROM RAW TOOL
// ARGUMENTS, so keeping them off `ctx.metadata` guarantees an operator who
// disabled `observability.hash_arguments` never gets an arg-derived hash
// leaked to transaction logs via a correlation marker (the identity hash is
// otherwise correlatable/dictionary-guessable). See `RequestContext` for the
// per-call identity/multiset semantics preserved by the accessors below.

/// Process-unique scope for private per-request dedup ledgers. Plugin instances
/// are immutable and shared through `Arc`, so one ID remains stable for the
/// lifetime of a cache snapshot; a rebuilt snapshot gets fresh IDs.
static NEXT_GOVERNOR_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Enforce,
    DryRun,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Mode::Enforce => "enforce",
            Mode::DryRun => "dry_run",
        }
    }
}

/// What to do with a buffered response body that carries a live tool-call
/// marker (see [`body_carries_tool_call_marker`]) from which no call could be
/// extracted — a provider tool-call shape this plugin cannot read.
///
/// This is deliberately NOT applied to arbitrary JSON: a plain REST body on a
/// shared proxy carries no tool surface at all and is forwarded under both
/// settings (the same scoping the "unparseable JSON response is forwarded"
/// limitation already uses). It applies only where the gateway can positively
/// see a tool call it could not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnknownShapeAction {
    /// Fail closed (default): treat the body as ungovernable, so `enforce`
    /// rejects it and `dry_run` records
    /// [`UNRECOGNIZED_SHAPE_OBSERVATION`] and forwards.
    Deny,
    /// Documented opt-out: forward the body as if it carried no tool calls.
    /// The observation is STILL recorded in both modes, so an unrecognized
    /// provider shape is never silently permitted.
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DefaultAction {
    Allow,
    Deny,
    RequireApproval,
}

/// Per-tool action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToolAction {
    Allow,
    Deny,
    RedactArgs,
    RequireApproval,
    DryRun,
}

/// Ordered risk band. Declaration order is the ordering (`Low < Critical`), so
/// `max` picks the most severe risk across a batch of tool calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    fn as_str(self) -> &'static str {
        match self {
            RiskLevel::Low => "low",
            RiskLevel::Medium => "medium",
            RiskLevel::High => "high",
            RiskLevel::Critical => "critical",
        }
    }

    fn from_str(value: &str) -> Option<Self> {
        match value {
            "low" => Some(RiskLevel::Low),
            "medium" => Some(RiskLevel::Medium),
            "high" => Some(RiskLevel::High),
            "critical" => Some(RiskLevel::Critical),
            _ => None,
        }
    }
}

/// What to do when the approval endpoint cannot be evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailOnError {
    Reject,
    Warn,
    Allow,
}

// ---------------------------------------------------------------------------
// Config structs
// ---------------------------------------------------------------------------

/// Which surfaces to inspect. Each is independently toggled.
#[derive(Debug, Clone, Copy)]
struct InspectConfig {
    request_tool_definitions: bool,
    response_tool_calls: bool,
    streaming_response_tool_calls: bool,
    mcp_tool_calls: bool,
    a2a_methods: bool,
}

impl InspectConfig {
    fn any_request(self) -> bool {
        self.request_tool_definitions || self.mcp_tool_calls || self.a2a_methods
    }

    /// True when policy can reach a concrete call whose `require_approval`
    /// action is resolved through the approval webhook. Bare request tool
    /// definitions carry only a name and deliberately treat
    /// `require_approval` as blocked without calling the webhook.
    fn any_approval_capable_surface(self) -> bool {
        self.response_tool_calls
            || self.streaming_response_tool_calls
            || self.mcp_tool_calls
            || self.a2a_methods
    }

    /// True when a buffered (non-SSE) response body must be governed. This
    /// includes streaming inspection, because a `stream: true` request whose
    /// backend answers with a plain `application/json` Chat Completions body
    /// (an SSE fallback) is delivered on the buffered path, not the stream
    /// inspector, and must still be screened.
    fn any_buffered_response(self) -> bool {
        self.response_tool_calls || self.streaming_response_tool_calls
    }
}

/// A named blocked-argument regex.
#[derive(Debug)]
struct BlockedArgPattern {
    name: String,
    regex: Regex,
}

/// Deterministic policy for a single tool name (or namespaced name like
/// `github.create_pr`, or an MCP/A2A method name).
struct ToolPolicy {
    action: ToolAction,
    risk: RiskLevel,
    max_arg_bytes: Option<usize>,
    required_args: Vec<String>,
    blocked_arg_patterns: Vec<BlockedArgPattern>,
    json_schema: Option<jsonschema::Validator>,
    /// Optional caller-identity scope for this policy.
    callers: CallerScope,
}

/// Per-tool caller-identity scope (`allowed_consumers`, `denied_consumers`,
/// `allowed_groups`, `denied_groups`), evaluated against the gateway-mapped
/// Consumer (its `username` and `acl_groups`). Empty means unrestricted.
#[derive(Default)]
struct CallerScope {
    allowed_consumers: HashSet<String>,
    denied_consumers: HashSet<String>,
    allowed_groups: HashSet<String>,
    denied_groups: HashSet<String>,
}

impl CallerScope {
    fn is_empty(&self) -> bool {
        self.allowed_consumers.is_empty()
            && self.denied_consumers.is_empty()
            && self.allowed_groups.is_empty()
            && self.denied_groups.is_empty()
    }

    /// `None` when `caller` may use the tool, else a fixed refusal phrase.
    ///
    /// A configured scope with no mapped Consumer fails closed: neither a deny
    /// list nor an allow list can be evaluated without one. A deny entry wins
    /// over an allow entry; with any allow list configured the caller must
    /// match at least one allowed consumer or group.
    fn refusal(&self, caller: Option<&Consumer>) -> Option<&'static str> {
        if self.is_empty() {
            return None;
        }
        let Some(caller) = caller else {
            return Some("restricted to identified consumers");
        };
        let username = caller.username.as_str();
        if self.denied_consumers.contains(username)
            || caller
                .acl_groups
                .iter()
                .any(|group| self.denied_groups.contains(group))
        {
            return Some("denied for this consumer");
        }
        let restricted = !self.allowed_consumers.is_empty() || !self.allowed_groups.is_empty();
        if restricted
            && !self.allowed_consumers.contains(username)
            && !caller
                .acl_groups
                .iter()
                .any(|group| self.allowed_groups.contains(group))
        {
            return Some("not permitted for this consumer");
        }
        None
    }
}

/// A `tools` key containing `*`, matched against tool names that have no exact
/// policy. `*` matches any run of characters (including none); the key is
/// anchored at both ends.
struct ToolGlob {
    pattern: String,
    policy: ToolPolicy,
}

/// `approval.headers` with every secret reference resolved.
type ResolvedApprovalHeaders = Vec<(reqwest::header::HeaderName, reqwest::header::HeaderValue)>;

/// One configured `approval.headers` value.
enum ApprovalHeaderValue {
    /// A literal value, validated at admission.
    Literal(reqwest::header::HeaderValue),
    /// A whole-value `${FERRUM_PLUGIN_SECRET_<NAME>}` reference, shape-checked at
    /// admission and resolved at the first approval call so config validation
    /// never needs the live secret.
    SecretEnv(String),
}

struct ApprovalHeader {
    name: reqwest::header::HeaderName,
    value: ApprovalHeaderValue,
}

/// Approval webhook configuration.
struct ApprovalConfig {
    endpoint_url: String,
    redacted_endpoint_url: String,
    hostname: String,
    timeout: Duration,
    cache_ttl: Duration,
    fail_on_error: FailOnError,
    include_arguments: bool,
    /// Operator-configured request headers (for example an `Authorization`
    /// credential for the approval service).
    headers: Vec<ApprovalHeader>,
    /// `headers` with every secret reference resolved, built once at the first
    /// approval call. A failed resolution is not cached and surfaces as an
    /// approval endpoint error (`fail_on_error`).
    resolved_headers: tokio::sync::OnceCell<ResolvedApprovalHeaders>,
}

impl ApprovalConfig {
    fn resolve_headers(&self) -> Result<ResolvedApprovalHeaders, String> {
        let mut resolved = Vec::with_capacity(self.headers.len());
        for header in &self.headers {
            let value = match &header.value {
                ApprovalHeaderValue::Literal(value) => value.clone(),
                ApprovalHeaderValue::SecretEnv(env_name) => {
                    let secret = resolve_plugin_secret_env(APPROVAL_HEADERS_FIELD, env_name)?;
                    let mut value =
                        crate::util::http_headers::header_value_from_text(&secret).map_err(|_| {
                            format!(
                                "{APPROVAL_HEADERS_FIELD} secret for `{}` is not a valid HTTP header value",
                                header.name
                            )
                        })?;
                    value.set_sensitive(true);
                    value
                }
            };
            resolved.push((header.name.clone(), value));
        }
        Ok(resolved)
    }
}

/// Response-shaping configuration.
#[derive(Debug, Clone)]
struct ResponseConfig {
    deny_status_code: u16,
    redaction_placeholder: String,
    streaming_deny_event: bool,
}

/// Observability configuration.
#[derive(Debug, Clone, Copy)]
struct ObservabilityConfig {
    emit_metadata: bool,
    hash_arguments: bool,
    max_argument_log_bytes: usize,
}

// ---------------------------------------------------------------------------
// Engine (shared between buffered, request, and streaming paths)
// ---------------------------------------------------------------------------

/// The policy engine, shared behind an `Arc` so the streaming inspector (which
/// cannot borrow the request `ctx`) evaluates against exactly the same policy
/// as the buffered/request paths.
struct GovernorEngine {
    mode: Mode,
    default_action: DefaultAction,
    /// Posture for an AI completion body whose tool-call envelope this plugin
    /// does not recognize. Lives on the engine (not the plugin) because the
    /// streaming inspector holds only an `Arc<GovernorEngine>`.
    unknown_shape_action: UnknownShapeAction,
    /// Exact-name policies. An exact key always wins over every glob key.
    tools: HashMap<String, ToolPolicy>,
    /// The exact keys that are another name of an A2A method, by the canonical
    /// name. Only a call that arrived as an A2A method reads them.
    a2a_keys: HashMap<&'static str, String>,
    /// Glob policies, pre-sorted most specific first (see
    /// [`tool_glob_specificity_order`]); the first match wins.
    tool_globs: Vec<ToolGlob>,
    approval: Option<ApprovalConfig>,
    response: ResponseConfig,
    observability: ObservabilityConfig,
    http_client: PluginHttpClient,
    /// Approval decisions keyed by SHA-256 of the canonical policy input
    /// (`consumer|proxy|model|provider|tool|raw_args` — every field the webhook
    /// receives that can change its decision), value is `(allowed, expiry)`.
    /// Bounded by [`MAX_APPROVAL_CACHE_ENTRIES`].
    approval_cache: DashMap<String, (bool, Instant)>,
    /// Serializes the approval-cache INSERT path (capacity check + eviction +
    /// insert) so concurrent approval resolutions cannot each observe
    /// `len() < MAX_APPROVAL_CACHE_ENTRIES` and race the map past the cap.
    /// Reads stay lock-free on the `DashMap`. A mutex is acceptable here: this
    /// guards the approval-webhook resolution path (an outbound HTTP call just
    /// completed), NOT the per-request proxy hot path, so the hot-path
    /// no-locks invariant does not apply.
    ///
    /// Holds the earliest expiry any cached decision may have, or `None` while
    /// nothing was cached. It is lowered before every insert and raised only by
    /// a full purge, so it is never later than a real expiry: a purge before it
    /// would remove nothing. It only decides whether to purge; a read always
    /// checks the entry's own expiry.
    approval_cache_insert_lock: std::sync::Mutex<Option<Instant>>,
    /// Test-only monotonic offset applied to approval-batch deadline arithmetic.
    /// Production construction leaves this at zero so the ceiling stays exactly
    /// [`MAX_APPROVAL_BATCH_DEADLINE`]. Cache TTLs continue to use wall time.
    approval_clock_offset_ms: AtomicU64,
}

/// A concrete tool call to evaluate (name + arguments).
struct ToolCall {
    name: String,
    /// Raw arguments as received (the OpenAI `function.arguments` JSON *string*,
    /// or the stringified MCP/A2A `params`). Blocked-pattern and byte-size
    /// checks run on this.
    raw_args: String,
    /// The arguments parsed as JSON, if they parse. Required-arg and JSON Schema
    /// checks run on this.
    parsed_args: Option<Value>,
    /// The arguments arrived as a JSON STRING whose content parses but carries
    /// duplicate object member names. `parsed_args` then holds the last-wins
    /// collapse of a document a first-key-wins backend reads differently, so the
    /// call cannot be policy-checked (advisory `GHSA-c78j-5w9p-cpq6`). Treated
    /// exactly like a missing name or a non-string argument delta: fail closed
    /// in enforce mode, forward in dry-run.
    args_ambiguous: bool,
    /// The call is an A2A method, which has other names besides `name`. A tool
    /// of another surface that happens to be called like a method has only its
    /// own.
    a2a_method: bool,
}

/// Deterministic per-call outcome, before any approval resolution.
enum PolicyOutcome {
    Allow,
    Deny(String),
    Redact(Vec<String>),
    RequireApproval,
    DryRun,
}

/// Outcome of a buffered `redact_args` body rewrite attempt.
enum RedactTransform {
    Unchanged,
    Changed,
    /// Redaction would exceed [`MAX_PARSE_BYTES`]; refuse to emit amplified
    /// bytes and force a fail-closed final re-check.
    AmplificationFailed,
}

/// Name-only policy outcome for a tool definition exposed to the model.
/// Approval cannot be resolved without concrete arguments, while a per-tool
/// dry-run remains observable without blocking the request.
enum DefinitionOutcome {
    Allow,
    DryRun(RiskLevel),
    Deny(RiskLevel),
}

impl DefinitionOutcome {
    /// The outcome of a name that two policies govern.
    fn stricter(self, other: Self) -> Self {
        match (self, other) {
            (Self::Deny(risk), Self::Deny(other)) => Self::Deny(risk.max(other)),
            (Self::Deny(risk), _) | (_, Self::Deny(risk)) => Self::Deny(risk),
            (Self::DryRun(risk), Self::DryRun(other)) => Self::DryRun(risk.max(other)),
            (Self::DryRun(risk), _) | (_, Self::DryRun(risk)) => Self::DryRun(risk),
            (Self::Allow, Self::Allow) => Self::Allow,
        }
    }
}

/// The type of a Chat Completions custom tool.
const CUSTOM_TOOL_TYPE: &str = "custom";
/// The type under which a request asks for the tools of an MCP server that the
/// provider calls.
const MCP_TOOL_TYPE: &str = "mcp";

/// Whether the name of a tool of this type says what the tool is, so that a
/// policy lists the name and not the type.
///
/// A namespace is a group of tools with names of their own. For the other types
/// the provider fixes the name: those that end in a date
/// (`{"type": "web_search_20250305", "name": "web_search"}`), and
/// `builtin_function`, whose names start with `$`.
fn is_type_of_fixed_name(tool_type: &str) -> bool {
    matches!(tool_type, "namespace" | "builtin_function")
        || tool_type.rsplit_once('_').is_some_and(|(_, date)| {
            date.len() == "YYYYMMDD".len() && date.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// Which policies govern one name in a request's tool definitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum DefinedAs {
    /// A tool, or the type of an entry whose name does not say what it is.
    Tool,
    /// A tool whose type can have a policy as well: [`CUSTOM_TOOL_TYPE`] or
    /// [`MCP_TOOL_TYPE`].
    ToolOfType(&'static str),
    /// The type of an entry whose name says what it is
    /// ([`is_type_of_fixed_name`]).
    TypeOfNamedTool,
    /// A built-in tool that a member turns on, with the snake_case spelling of
    /// that member.
    BuiltIn(&'static str),
}

/// One name that a request's tool definitions expose to the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct DefinedName<'a> {
    name: &'a str,
    defined_as: DefinedAs,
}

/// Correlation metadata attached to approval requests and audit logs.
#[derive(Debug, Clone, Default)]
struct CorrelationMeta {
    request_id: String,
    /// Display identity (Consumer username, else the external subject). Not
    /// authority-qualified; decisions key on `principal`.
    consumer: Option<String>,
    /// Authority-qualified caller identity: a mapped Consumer by namespace and
    /// record id, or an external subject together with the realm (mechanism +
    /// verifying-authority digest) that vouched for it. Equal subject strings
    /// from different authorities are different principals, so this — not the
    /// bare `consumer` string — keys approval caching and governed-call
    /// identities, and is sent to the webhook as `principal`.
    principal: Option<Value>,
    /// The mapped Consumer, for per-tool `allowed_*` / `denied_*` scopes.
    caller: Option<Arc<Consumer>>,
    proxy: Option<String>,
    model: Option<String>,
    provider: Option<String>,
    /// The request's gateway hop count, carried as `X-Ferrum-Hops` on the
    /// approval call. Never part of the approval request body.
    proxy_hops: Option<u8>,
}

/// Bundled inputs for one approval evaluation, keeping the resolve/call
/// signatures small.
struct ApprovalInput<'a> {
    corr: &'a CorrelationMeta,
    name: &'a str,
    raw_args: &'a str,
    arg_hash: &'a str,
    risk: RiskLevel,
    ns: &'a AtomicU64,
}

/// Per-call decision after resolution.
struct CallDecision {
    name: String,
    /// Key of the `tools` policy that governed the call (exact name or glob),
    /// `None` when `default_action` decided.
    policy_id: Option<String>,
    risk: RiskLevel,
    label: &'static str,
    blocks: bool,
    /// Operational fail-closed rejection rather than a deterministic policy
    /// denial. These retain `502 Bad Gateway` semantics.
    fail_closed: bool,
    redact_patterns: Vec<String>,
    approval_id: Option<String>,
    arguments_hash: Option<String>,
    reason: Option<String>,
}

/// The approval-dependent fields of one [`CallDecision`], computed by an
/// approval resolution that runs concurrently with its batch siblings and
/// applied to the decision afterwards.
#[derive(Clone)]
struct ApprovalResolution {
    label: &'static str,
    blocks: bool,
    fail_closed: bool,
    approval_id: Option<String>,
    reason: Option<String>,
}

impl ApprovalResolution {
    /// Dry-run: the webhook is never called; the observational label stands.
    fn observed() -> Self {
        Self {
            label: "require_approval",
            blocks: false,
            fail_closed: false,
            approval_id: None,
            reason: None,
        }
    }

    fn approved(approval_id: Option<String>) -> Self {
        Self {
            label: "approved",
            blocks: false,
            fail_closed: false,
            approval_id,
            reason: None,
        }
    }

    fn refused(fail_closed: bool, approval_id: Option<String>, reason: &str) -> Self {
        Self {
            label: "approval_denied",
            blocks: true,
            fail_closed,
            approval_id,
            reason: Some(reason.to_string()),
        }
    }

    fn apply(self, decision: &mut CallDecision) {
        decision.label = self.label;
        decision.blocks = self.blocks;
        decision.fail_closed = self.fail_closed;
        decision.approval_id = self.approval_id;
        decision.reason = self.reason;
    }
}

/// Aggregate decision across a batch of tool calls.
struct BatchDecision {
    per_call: Vec<CallDecision>,
    /// True when at least one call blocks *and* mode is enforce.
    enforce_blocks: bool,
    fail_closed: bool,
    overall_label: &'static str,
    max_risk: RiskLevel,
    deny_reason: Option<String>,
    /// Successful buffered `redact_args` rewrites computed during amplification
    /// preflight (keyed by [`redaction_memo_key`]). Aggregate value bytes are
    /// capped at [`MAX_PARSE_BYTES`] so the transform path can reuse them
    /// without retaining more than one inspectable window of hostile data.
    redaction_memos: HashMap<String, String>,
}

fn label_rank(label: &str) -> u8 {
    match label {
        "deny" => 6,
        "approval_denied" => 5,
        "require_approval" => 4,
        "approved" => 3,
        "dry_run" => 2,
        _ => 1, // allow / redact-forward
    }
}

/// Record the aggregate `ai_tool_governor.decision` metadata, keeping the
/// HIGHEST-severity label seen across every inspected surface of one request or
/// response. A single request JSON can carry several governable surfaces (a
/// `tools[]` definition, an MCP `tools/call`, an A2A method), each governed and
/// metadata-written in turn; in `dry_run` inspection CONTINUES past a blocking
/// surface so a later allowed surface would otherwise clobber an earlier
/// `deny` and under-report would-be-rejected requests in rollout logs. Ranking
/// by `label_rank` (mirroring the per-batch `overall_label` aggregation) makes a
/// recorded `deny`/`approval_denied` STICKY — an `allow` never downgrades it —
/// while a higher-severity label still upgrades a recorded `allow`. Enforce mode
/// is unaffected: it rejects at the first blocking surface, so no later write
/// runs to clobber the decision.
fn set_decision_metadata<MS: std::hash::BuildHasher>(
    m: &mut HashMap<String, String, MS>,
    label: &str,
) {
    let keep_existing = m
        .get("ai_tool_governor.decision")
        .is_some_and(|existing| label_rank(existing) >= label_rank(label));
    if keep_existing {
        return;
    }
    m.insert("ai_tool_governor.decision".to_string(), label.to_string());
}

/// Fold `values` into the comma-delimited observation ledger `existing`,
/// preserving arrival order and bounding the result. Returns the rebuilt ledger
/// and how many DISTINCT values did not fit.
///
/// Deduplication builds one borrowed set per call rather than rescanning the
/// whole accumulated string once per appended value, so folding successive
/// batches into one stream ledger costs time linear in the values seen instead
/// of quadratic in the values already retained. The result is capped at
/// [`MAX_METADATA_LEDGER_ENTRIES`] entries and [`MAX_METADATA_LEDGER_BYTES`]
/// bytes, and each value at [`MAX_METADATA_VALUE_BYTES`], so a stream that
/// keeps emitting distinct tool names can no longer grow this slot without
/// limit. Truncation is a fixed point: re-folding an already-stored value
/// reproduces it byte for byte, so the terminal slot merge is idempotent.
///
/// A value that contains a comma is withheld ([`METADATA_VALUE_WITH_COMMA`]).
/// `existing` holds none, because this function built it.
///
/// Bounding is observational only. Every tool call is still governed, the
/// sticky highest-severity `decision` and the maximum `risk` are unaffected,
/// and the omitted count keeps a capped ledger from reading as complete. Two
/// values that differ only past [`MAX_METADATA_VALUE_BYTES`] therefore collapse
/// into one retained entry rather than defeating the bound.
fn bounded_csv_merge<'a>(existing: &'a str, values: &[&'a str]) -> (String, u64) {
    let mut merged = String::new();
    let mut seen: std::collections::HashSet<&'a str> = std::collections::HashSet::new();
    let mut entries = 0usize;
    let mut omitted = 0u64;
    let retained = existing.split(',').filter(|value| !value.is_empty());
    let incoming = values
        .iter()
        .copied()
        .filter(|value| !value.is_empty())
        .map(|value| {
            if value.contains(',') {
                METADATA_VALUE_WITH_COMMA
            } else {
                value
            }
        });
    for value in retained.chain(incoming) {
        let kept = truncate_str(value, MAX_METADATA_VALUE_BYTES);
        if !seen.insert(kept) {
            continue;
        }
        let marker = if kept.len() < value.len() {
            METADATA_VALUE_TRUNCATION_MARKER
        } else {
            ""
        };
        let needs_delimiter = !merged.is_empty();
        let width = usize::from(needs_delimiter) + kept.len() + marker.len();
        if entries >= MAX_METADATA_LEDGER_ENTRIES
            || merged.len().saturating_add(width) > MAX_METADATA_LEDGER_BYTES
        {
            omitted = omitted.saturating_add(1);
            continue;
        }
        if needs_delimiter {
            merged.push(',');
        }
        merged.push_str(kept);
        merged.push_str(marker);
        entries += 1;
    }
    (merged, omitted)
}

/// Accumulate the count of observations dropped by [`bounded_csv_merge`] under
/// [`OBSERVATIONS_OMITTED_KEY`], so a capped ledger is never silently short.
fn record_omitted_observations<MS: std::hash::BuildHasher>(
    m: &mut HashMap<String, String, MS>,
    omitted: u64,
) {
    if omitted == 0 {
        return;
    }
    let total = m
        .get(OBSERVATIONS_OMITTED_KEY)
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0)
        .saturating_add(omitted);
    m.insert(OBSERVATIONS_OMITTED_KEY.to_string(), total.to_string());
}

/// Keep comma-delimited decision metadata aligned with the highest-severity
/// decision. A higher-severity batch replaces values from a weaker decision,
/// while an equal-severity batch merges values so multiple inspected surfaces
/// or plugin instances cannot hide one another's findings. Either way the
/// stored ledger stays bounded (see [`bounded_csv_merge`]).
fn set_ranked_csv_metadata<MS: std::hash::BuildHasher>(
    m: &mut HashMap<String, String, MS>,
    key: &str,
    previous_rank: u8,
    batch_rank: u8,
    values: &[&str],
) {
    if batch_rank < previous_rank {
        return;
    }
    if batch_rank == previous_rank && values.is_empty() {
        return;
    }
    let (merged, omitted) = {
        // A higher-severity batch discards the weaker decision's ledger, so it
        // starts from an empty accumulator instead of the retained values.
        let existing = if batch_rank > previous_rank {
            ""
        } else {
            m.get(key).map(String::as_str).unwrap_or_default()
        };
        bounded_csv_merge(existing, values)
    };
    if merged.is_empty() {
        m.remove(key);
    } else {
        m.insert(key.to_string(), merged);
    }
    record_omitted_observations(m, omitted);
}

/// Keep risk aligned with the sticky decision while preserving the maximum
/// risk among batches at the SAME decision severity. A stronger decision
/// replaces a weaker decision's risk even when the weaker call happened to
/// carry a higher risk label; lower-severity later batches cannot downgrade or
/// overwrite the winning decision's risk.
fn set_ranked_risk_metadata<MS: std::hash::BuildHasher>(
    m: &mut HashMap<String, String, MS>,
    previous_rank: u8,
    batch_rank: u8,
    risk: RiskLevel,
) {
    if batch_rank < previous_rank {
        return;
    }
    let risk = if batch_rank == previous_rank {
        m.get("ai_tool_governor.risk")
            .and_then(|value| RiskLevel::from_str(value))
            .map_or(risk, |existing| existing.max(risk))
    } else {
        risk
    };
    m.insert(
        "ai_tool_governor.risk".to_string(),
        risk.as_str().to_string(),
    );
}

impl GovernorEngine {
    /// Instant used for the whole-batch approval deadline. Production offset is
    /// zero; tests may advance it without sleeping the real 30s ceiling.
    fn approval_now(&self) -> Instant {
        let offset = Duration::from_millis(self.approval_clock_offset_ms.load(Ordering::Relaxed));
        Instant::now()
            .checked_add(offset)
            .unwrap_or_else(Instant::now)
    }

    /// The policy governing `name`: the exact key when one exists, otherwise
    /// the most specific matching glob key. Returns the policy key with it.
    fn policy_for(&self, name: &str) -> Option<(&str, &ToolPolicy)> {
        self.policy_for_spellings(name, &[])
    }

    /// The policy governing one concrete call.
    fn policy_for_call(&self, call: &ToolCall) -> Option<(&str, &ToolPolicy)> {
        if !call.a2a_method {
            return self.policy_for(&call.name);
        }
        // A2A request extraction names a method canonically (`message/send`)
        // whichever name the client sent. A key written for the other name
        // (`SendMessage`, `Send*`) governs the same method, so it must match too.
        if let Some(key) = self.a2a_keys.get(call.name.as_str()) {
            return self.policy_for(key);
        }
        let aliases = super::a2a_gateway::a2a_method_aliases(&call.name);
        self.policy_for_spellings(&call.name, aliases)
    }

    fn policy_for_spellings(
        &self,
        name: &str,
        other_spellings: &[&str],
    ) -> Option<(&str, &ToolPolicy)> {
        if let Some((key, policy)) = self.tools.get_key_value(name) {
            return Some((key.as_str(), policy));
        }
        self.glob_policy_for(name, other_spellings)
            .map(|glob| (glob.pattern.as_str(), &glob.policy))
    }

    /// The most specific glob key that matches a name or one of its other
    /// spellings.
    fn glob_policy_for(&self, name: &str, other_spellings: &[&str]) -> Option<&ToolGlob> {
        self.tool_globs.iter().find(|glob| {
            tool_glob_matches(&glob.pattern, name)
                || other_spellings
                    .iter()
                    .any(|spelling| tool_glob_matches(&glob.pattern, spelling))
        })
    }

    /// Deterministic evaluation of one tool call. Returns the outcome, the key
    /// of the policy that matched (if any), and the call's risk.
    fn evaluate(
        &self,
        call: &ToolCall,
        caller: Option<&Consumer>,
    ) -> (PolicyOutcome, Option<&str>, RiskLevel) {
        let name = call.name.as_str();
        let raw_args = call.raw_args.as_str();
        let parsed = call.parsed_args.as_ref();
        let Some((policy_id, policy)) = self.policy_for_call(call) else {
            let outcome = match self.default_action {
                DefaultAction::Allow => PolicyOutcome::Allow,
                DefaultAction::Deny => {
                    PolicyOutcome::Deny(format!("tool '{name}' is not in the allowlist"))
                }
                DefaultAction::RequireApproval => PolicyOutcome::RequireApproval,
            };
            return (outcome, None, RiskLevel::Low);
        };
        let matched = Some(policy_id);

        if policy.action == ToolAction::Deny {
            return (
                PolicyOutcome::Deny(format!("tool '{name}' is denied by policy")),
                matched,
                policy.risk,
            );
        }

        // Per-tool dry-run forwards while only recording the observational
        // decision, so it must short-circuit BEFORE the enforcing argument
        // checks below — otherwise a dry-run tool with `max_arg_bytes` /
        // `required_args` / `json_schema` / `blocked_arg_patterns` would still
        // reject in enforce mode instead of letting operators observe safely.
        if policy.action == ToolAction::DryRun {
            return (PolicyOutcome::DryRun, matched, policy.risk);
        }

        // Caller-identity scope: decided before any argument check, and before
        // approval, so a caller outside the scope never reaches the webhook.
        if let Some(refusal) = policy.callers.refusal(caller) {
            return (
                PolicyOutcome::Deny(format!("tool '{name}' is {refusal}")),
                matched,
                policy.risk,
            );
        }

        if let Some(max) = policy.max_arg_bytes
            && raw_args.len() > max
        {
            return (
                PolicyOutcome::Deny(format!(
                    "tool '{name}' arguments exceed max_arg_bytes ({} > {max})",
                    raw_args.len()
                )),
                matched,
                policy.risk,
            );
        }

        if !policy.required_args.is_empty() {
            match parsed.and_then(Value::as_object) {
                Some(obj) => {
                    for req in &policy.required_args {
                        if !obj.contains_key(req) {
                            return (
                                PolicyOutcome::Deny(format!(
                                    "tool '{name}' missing required argument '{req}'"
                                )),
                                matched,
                                policy.risk,
                            );
                        }
                    }
                }
                None => {
                    return (
                        PolicyOutcome::Deny(format!(
                            "tool '{name}' arguments are not a JSON object"
                        )),
                        matched,
                        policy.risk,
                    );
                }
            }
        }

        if let Some(validator) = &policy.json_schema {
            let valid = matches!(parsed, Some(v) if validator.validate(v).is_ok());
            if !valid {
                return (
                    PolicyOutcome::Deny(format!(
                        "tool '{name}' arguments failed JSON Schema validation"
                    )),
                    matched,
                    policy.risk,
                );
            }
        }

        // String-argument dialects (OpenAI / Cohere `function.arguments`) carry
        // model-controlled JSON SOURCE, so a JSON escape (`\u005f`, `\/`, …)
        // can hide a secret from a regex run over the raw text while the
        // executing runtime decodes it. Screen the decoded views too.
        let decoded = if policy.blocked_arg_patterns.is_empty() {
            DecodedArgumentViews::empty()
        } else {
            DecodedArgumentViews::new(raw_args, parsed)
        };
        // An escaped arguments document that is well-formed JSON but too deep
        // for the inspection parser has no decoded view at all, so its escapes
        // could hide a match from every check below: uninspectable.
        if !policy.blocked_arg_patterns.is_empty()
            && parsed.is_none()
            && raw_args.contains('\\')
            && is_well_formed_json(raw_args.as_bytes())
        {
            return (
                PolicyOutcome::Deny(format!(
                    "tool '{name}' arguments exceed the inspection parser's limits and cannot be screened for blocked patterns"
                )),
                matched,
                policy.risk,
            );
        }
        let redacting = policy.action == ToolAction::RedactArgs;
        let mut matched_patterns = Vec::new();
        for bp in &policy.blocked_arg_patterns {
            // Redaction can only act on raw matches; its decoded coverage is
            // decided separately below.
            if bp.regex.is_match(raw_args) || (!redacting && decoded.any_match(&bp.regex)) {
                matched_patterns.push(bp.name.clone());
            }
        }
        // Redaction rewrites the raw text, so it removes only the occurrences
        // visible there. Decide on the decoded views of the ACTUAL rewritten
        // arguments (this plugin's own placeholders removed): any surviving
        // match is an escape-hidden occurrence the rewrite cannot remove.
        let decoded_only = redacting
            && !decoded.is_empty()
            && self.redaction_leaves_decoded_match(raw_args, &policy.blocked_arg_patterns);
        if decoded_only {
            return (
                PolicyOutcome::Deny(format!(
                    "tool '{name}' arguments match a blocked pattern only in their JSON-decoded form and cannot be redacted in place"
                )),
                matched,
                policy.risk,
            );
        }
        if !matched_patterns.is_empty() && !redacting {
            return (
                PolicyOutcome::Deny(format!(
                    "tool '{name}' arguments matched blocked pattern(s): {}",
                    matched_patterns.join(", ")
                )),
                matched,
                policy.risk,
            );
        }

        let outcome = match policy.action {
            ToolAction::Allow => PolicyOutcome::Allow,
            ToolAction::RedactArgs => PolicyOutcome::Redact(matched_patterns),
            ToolAction::RequireApproval => PolicyOutcome::RequireApproval,
            // Both returned above; kept total without an `unreachable!`.
            ToolAction::DryRun => PolicyOutcome::DryRun,
            ToolAction::Deny => PolicyOutcome::Deny(format!("tool '{name}' is denied by policy")),
        };
        (outcome, matched, policy.risk)
    }

    /// Whether a blocked pattern still matches a JSON-decoded view of the
    /// arguments AFTER `redact_args` rewrote the raw text. This plugin's own
    /// rendered placeholders are removed from each view first, so a pattern
    /// that matches its own placeholder is not re-flagged. A rewrite that
    /// cannot be computed or no longer parses is left to the redaction paths,
    /// which already fail closed on amplification.
    fn redaction_leaves_decoded_match(
        &self,
        raw_args: &str,
        patterns: &[BlockedArgPattern],
    ) -> bool {
        let placeholder = &self.response.redaction_placeholder;
        let Ok((redacted, _)) = redact_arguments(raw_args, patterns, placeholder) else {
            return false;
        };
        let Ok(rewritten) = serde_json::from_str::<Value>(&redacted) else {
            return false;
        };
        let rendered: Vec<String> = patterns
            .iter()
            .filter_map(|pattern| render_redaction_placeholder(placeholder, &pattern.name).ok())
            .filter(|rendered| !rendered.is_empty())
            .collect();
        let strip = |view: &str| -> String {
            let mut view = view.to_string();
            for rendered in &rendered {
                view = view.replace(rendered.as_str(), "");
            }
            view
        };
        let mut views = vec![strip(rewritten.to_string().as_str())];
        views.extend(json_string_leaves(&rewritten).into_iter().map(strip));
        patterns
            .iter()
            .any(|pattern| views.iter().any(|view| pattern.regex.is_match(view)))
    }

    /// Govern one name of a tool *definition*.
    ///
    /// A tool whose type can have a policy is governed by its own name first. An
    /// exact key for the type applies as well, so that denying a type denies all
    /// of its tools. A tool that no key names falls to the policy of its type
    /// before `default_action`, so that allowing a type allows its tools.
    ///
    /// The type that goes with a fixed name is governed only by a key that spells
    /// it: such a type (`web_search_20250305`) is not what a policy lists.
    ///
    /// A built-in tool has two spellings and one name, so a key in either of them
    /// governs both.
    fn definition_outcome(
        &self,
        defined: DefinedName<'_>,
        caller: Option<&Consumer>,
    ) -> DefinitionOutcome {
        let outcome = |policy| self.definition_policy_outcome(policy, caller);
        let own = self.policy_for(defined.name).map(|(_, policy)| policy);
        match defined.defined_as {
            DefinedAs::Tool => outcome(own),
            DefinedAs::ToolOfType(tool_type) if own.is_none() => {
                outcome(self.policy_for(tool_type).map(|(_, policy)| policy))
            }
            DefinedAs::ToolOfType(tool_type) => match self.tools.get(tool_type) {
                Some(policy) => outcome(own).stricter(outcome(Some(policy))),
                None => outcome(own),
            },
            DefinedAs::TypeOfNamedTool => match self.tools.get(defined.name) {
                Some(policy) => outcome(Some(policy)),
                None => DefinitionOutcome::Allow,
            },
            DefinedAs::BuiltIn(snake_case) => {
                let spellings = [defined.name, snake_case];
                match spellings.map(|name| self.tools.get(name)) {
                    [Some(one), Some(other)] => outcome(Some(one)).stricter(outcome(Some(other))),
                    [Some(policy), None] | [None, Some(policy)] => outcome(Some(policy)),
                    [None, None] => outcome(
                        self.glob_policy_for(defined.name, &[snake_case])
                            .map(|glob| &glob.policy),
                    ),
                }
            }
        }
    }

    /// What a policy, or `default_action` without one, says about a definition
    /// (name only, no arguments).
    /// `require_approval` cannot be resolved for a bare definition because
    /// there are no concrete arguments to send to the approval webhook. A
    /// definition outside the caller's identity scope is refused like a denied
    /// tool: the model should never be offered a tool this caller may not use.
    fn definition_policy_outcome(
        &self,
        policy: Option<&ToolPolicy>,
        caller: Option<&Consumer>,
    ) -> DefinitionOutcome {
        match policy {
            Some(policy)
                if matches!(
                    policy.action,
                    ToolAction::Deny | ToolAction::RequireApproval
                ) =>
            {
                DefinitionOutcome::Deny(policy.risk)
            }
            Some(policy) if policy.action == ToolAction::DryRun => {
                DefinitionOutcome::DryRun(policy.risk)
            }
            Some(policy) if policy.callers.refusal(caller).is_some() => {
                DefinitionOutcome::Deny(policy.risk)
            }
            Some(_) => DefinitionOutcome::Allow,
            None if matches!(
                self.default_action,
                DefaultAction::Deny | DefaultAction::RequireApproval
            ) =>
            {
                DefinitionOutcome::Deny(RiskLevel::Low)
            }
            None => DefinitionOutcome::Allow,
        }
    }

    /// Govern a batch of concrete tool calls. `redaction_unavailable` treats a
    /// matched `redact_args` pattern as a block (fail closed): on paths that
    /// cannot rewrite the arguments in place — mid-stream SSE deltas, the
    /// request body (no request-body transform), and the post-transform final
    /// response re-check — the safe behavior is to reject rather than forward an
    /// unredacted secret. Only a buffered response whose status permits the
    /// `transform_response_body` redaction hook passes `false`; range/delta
    /// representations preserve their bytes and therefore pass `true`.
    async fn govern_calls(
        &self,
        corr: &CorrelationMeta,
        calls: &[ToolCall],
        ns: &AtomicU64,
        redaction_unavailable: bool,
    ) -> BatchDecision {
        if calls.len() > MAX_GOVERNABLE_CALLS {
            // Fail closed before any approval fan-out: a 4 MiB body can encode
            // far more unique calls than a single request should resolve.
            let reason = format!(
                "tool call batch exceeds the governable call limit ({MAX_GOVERNABLE_CALLS})"
            );
            let per_call = calls
                .iter()
                .take(MAX_GOVERNABLE_CALLS.saturating_add(1))
                .map(|call| CallDecision {
                    name: call.name.clone(),
                    policy_id: None,
                    risk: RiskLevel::High,
                    label: "deny",
                    blocks: true,
                    fail_closed: true,
                    redact_patterns: Vec::new(),
                    approval_id: None,
                    arguments_hash: self
                        .observability
                        .hash_arguments
                        .then(|| sha256_hex(&call.raw_args)),
                    reason: Some(reason.clone()),
                })
                .collect();
            return BatchDecision {
                per_call,
                enforce_blocks: self.mode == Mode::Enforce,
                fail_closed: true,
                overall_label: "deny",
                max_risk: RiskLevel::High,
                deny_reason: Some(reason),
                redaction_memos: HashMap::new(),
            };
        }

        let caller = corr.caller.as_deref();
        let mut per_call = Vec::with_capacity(calls.len());
        // Evaluation can run JSON Schema validation and every configured
        // blocked-argument regex. Cache it for the deterministic-denial
        // pre-scan and the main loop instead of doing that work twice.
        let evaluations: Vec<_> = calls
            .iter()
            .map(|call| self.evaluate(call, caller))
            .collect();
        // Preflight every deterministic redaction once before resolving any
        // approval. Keep successful rewrites (aggregate-capped) so the
        // buffered transform reuses them instead of recomputing hostile
        // argument expansions. An earlier require_approval call must not fan
        // out when a later redaction already makes the batch unshippable.
        let mut redaction_memos = HashMap::new();
        let mut redacted_argument_bytes = 0usize;
        let mut redaction_amplification = vec![false; calls.len()];
        for (index, (call, (outcome, _, _))) in calls.iter().zip(evaluations.iter()).enumerate() {
            let PolicyOutcome::Redact(patterns) = outcome else {
                continue;
            };
            if redaction_unavailable || patterns.is_empty() {
                continue;
            }
            let Some((_, policy)) = self.policy_for_call(call) else {
                continue;
            };
            let Ok((redacted, changed)) = redact_arguments(
                &call.raw_args,
                &policy.blocked_arg_patterns,
                &self.response.redaction_placeholder,
            ) else {
                // The enforce-mode batch is already unshippable. Mark later
                // redactions unavailable and stop before hostile siblings can
                // each force another bounded-but-expensive expansion.
                redaction_amplification[index..].fill(true);
                break;
            };
            if !changed {
                continue;
            }
            let Some(next_total) = redacted_argument_bytes.checked_add(redacted.len()) else {
                redaction_amplification[index..].fill(true);
                break;
            };
            if next_total > MAX_PARSE_BYTES {
                redaction_amplification[index..].fill(true);
                break;
            }
            redacted_argument_bytes = next_total;
            redaction_memos.insert(redaction_memo_key(&call.name, &call.raw_args), redacted);
        }
        let skip_approvals = self.mode == Mode::Enforce
            && (evaluations.iter().any(|(outcome, _, _)| match outcome {
                PolicyOutcome::Deny(_) => true,
                PolicyOutcome::Redact(patterns) => redaction_unavailable && !patterns.is_empty(),
                _ => false,
            }) || redaction_amplification.iter().any(|failed| *failed));
        // Whole-batch approval deadline: approval waits cannot exceed this
        // ceiling even when every call misses the cache.
        let approval_deadline = self
            .approval_now()
            .checked_add(MAX_APPROVAL_BATCH_DEADLINE)
            .unwrap_or_else(|| self.approval_now());

        // Deterministic decisions first; approval-gated calls are collected and
        // resolved together below with bounded concurrency.
        let mut pending_approvals: Vec<usize> = Vec::new();
        for (index, ((call, (outcome, policy_id, risk)), amplification)) in calls
            .iter()
            .zip(evaluations)
            .zip(redaction_amplification.iter().copied())
            .enumerate()
        {
            let arguments_hash = self
                .observability
                .hash_arguments
                .then(|| sha256_hex(&call.raw_args));

            let mut cd = CallDecision {
                name: call.name.clone(),
                policy_id: policy_id.map(str::to_string),
                risk,
                label: "allow",
                blocks: false,
                fail_closed: false,
                redact_patterns: Vec::new(),
                approval_id: None,
                arguments_hash,
                reason: None,
            };

            match outcome {
                PolicyOutcome::Allow => {}
                PolicyOutcome::DryRun => {
                    // Per-tool dry-run: forward, but record the observational label.
                    cd.label = "dry_run";
                }
                PolicyOutcome::Deny(reason) => {
                    cd.label = "deny";
                    cd.blocks = true;
                    cd.reason = Some(reason);
                }
                PolicyOutcome::Redact(patterns) => {
                    if redaction_unavailable && !patterns.is_empty() {
                        cd.label = "deny";
                        cd.blocks = true;
                        cd.fail_closed = true;
                        cd.reason = Some(format!(
                            "tool '{}' matched a redact_args policy on a path where arguments cannot be redacted in place (failing closed)",
                            call.name
                        ));
                    } else if !patterns.is_empty() {
                        if amplification {
                            cd.label = "deny";
                            cd.blocks = true;
                            cd.fail_closed = true;
                            cd.reason = Some(format!(
                                "tool '{}' redact_args output would exceed the inspectable size limit",
                                call.name
                            ));
                        } else {
                            cd.label = "allow";
                            cd.redact_patterns = patterns;
                        }
                    } else {
                        cd.label = "allow";
                    }
                }
                PolicyOutcome::RequireApproval => {
                    // Observational label until (and unless) the webhook
                    // resolves it; a call never started keeps it.
                    cd.label = "require_approval";
                    if !skip_approvals {
                        pending_approvals.push(index);
                    }
                }
            }
            per_call.push(cd);
        }

        if !pending_approvals.is_empty() {
            self.resolve_pending_approvals(
                corr,
                calls,
                ns,
                approval_deadline,
                &pending_approvals,
                &mut per_call,
            )
            .await;
        }

        // Raw arguments are logged only when the operator explicitly opts in
        // with a positive `max_argument_log_bytes`, and only for a blocked
        // call (audit trail). Default 0 keeps secrets out of logs entirely.
        if self.observability.max_argument_log_bytes > 0 {
            for (call, cd) in calls.iter().zip(per_call.iter()) {
                if !cd.blocks {
                    continue;
                }
                debug!(
                    target: "ai_tool_governor",
                    tool = %call.name,
                    decision = cd.label,
                    "blocked tool call arguments excerpt: {}",
                    truncate_str(&call.raw_args, self.observability.max_argument_log_bytes)
                );
            }
        }

        let enforce = self.mode == Mode::Enforce;
        let enforce_blocks = enforce && per_call.iter().any(|c| c.blocks);
        let fail_closed = per_call.iter().any(|c| c.blocks && c.fail_closed);
        let overall_label = per_call
            .iter()
            .map(|c| c.label)
            .max_by_key(|l| label_rank(l))
            .unwrap_or("allow");
        let max_risk = per_call
            .iter()
            .map(|c| c.risk)
            .max()
            .unwrap_or(RiskLevel::Low);
        let deny_reason = per_call
            .iter()
            .find(|c| c.blocks)
            .and_then(|c| c.reason.clone());
        // Drop preflight rewrites when the batch cannot ship them (deny) or
        // when dry-run will not run the transform: avoids retaining hostile
        // redacted argument bytes with no consumer.
        if self.mode == Mode::DryRun
            || enforce_blocks
            || redaction_amplification.iter().any(|failed| *failed)
        {
            redaction_memos.clear();
        }

        BatchDecision {
            per_call,
            enforce_blocks,
            fail_closed,
            overall_label,
            max_risk,
            deny_reason,
            redaction_memos,
        }
    }

    /// Resolve the batch's approval-gated calls (`pending` indexes into
    /// `calls` / `per_call`) with at most [`MAX_CONCURRENT_APPROVALS`] webhook
    /// calls in flight.
    ///
    /// Every call shares `approval_deadline`. Once an enforce-mode call blocks
    /// no further webhook call is STARTED — calls already in flight finish and
    /// are recorded — and the unstarted ones keep their observational
    /// `require_approval` label. Calls identical in name, arguments, and risk
    /// share a single resolution when decisions are cacheable
    /// (`cache_ttl_seconds > 0`), exactly as the second one would have hit the
    /// approval cache; the shared result carries no fresh `approval_id`, like a
    /// cache hit.
    async fn resolve_pending_approvals(
        &self,
        corr: &CorrelationMeta,
        calls: &[ToolCall],
        ns: &AtomicU64,
        approval_deadline: Instant,
        pending: &[usize],
        per_call: &mut [CallDecision],
    ) {
        use futures_util::stream::{FuturesUnordered, StreamExt};

        let share_identical = self
            .approval
            .as_ref()
            .is_some_and(|approval| approval.cache_ttl > Duration::ZERO);
        // Leader index for every distinct call, and the followers that reuse its
        // resolution. The parts are those of the approval cache key that can
        // differ within one batch.
        let mut leaders: Vec<usize> = Vec::with_capacity(pending.len());
        let mut followers: Vec<(usize, usize)> = Vec::new();
        if share_identical {
            let mut first_seen: HashMap<(&str, &str, &str), usize> = HashMap::new();
            for &index in pending {
                let call = &calls[index];
                let risk = per_call[index].risk.as_str();
                match first_seen.entry((call.name.as_str(), call.raw_args.as_str(), risk)) {
                    std::collections::hash_map::Entry::Occupied(leader) => {
                        followers.push((index, *leader.get()));
                    }
                    std::collections::hash_map::Entry::Vacant(slot) => {
                        slot.insert(index);
                        leaders.push(index);
                    }
                }
            }
        } else {
            leaders.extend_from_slice(pending);
        }

        let mut queue = leaders.into_iter();
        let mut in_flight = FuturesUnordered::new();
        let mut resolved: HashMap<usize, ApprovalResolution> = HashMap::new();
        let mut stop = false;
        loop {
            while !stop && in_flight.len() < MAX_CONCURRENT_APPROVALS {
                let Some(index) = queue.next() else {
                    break;
                };
                let risk = per_call[index].risk;
                let arguments_hash = per_call[index].arguments_hash.clone();
                let call = &calls[index];
                in_flight.push(async move {
                    let resolution = self
                        .resolve_require_approval(
                            corr,
                            call,
                            ns,
                            approval_deadline,
                            risk,
                            arguments_hash,
                        )
                        .await;
                    (index, resolution)
                });
            }
            let Some((index, resolution)) = in_flight.next().await else {
                break;
            };
            if resolution.blocks && self.mode == Mode::Enforce {
                stop = true;
            }
            resolved.insert(index, resolution);
        }

        for (index, leader) in followers {
            if let Some(resolution) = resolved.get(&leader) {
                let mut shared = resolution.clone();
                shared.approval_id = None;
                shared.apply(&mut per_call[index]);
            }
        }
        for (index, resolution) in resolved {
            resolution.apply(&mut per_call[index]);
        }
    }

    /// Resolve one `require_approval` outcome, honoring dry-run mode, the
    /// approval cache, the webhook, the whole-batch deadline, and
    /// `fail_on_error`.
    async fn resolve_require_approval(
        &self,
        corr: &CorrelationMeta,
        call: &ToolCall,
        ns: &AtomicU64,
        approval_deadline: Instant,
        risk: RiskLevel,
        arguments_hash: Option<String>,
    ) -> ApprovalResolution {
        // Dry-run never calls the webhook (a rollout must have no side effects);
        // it records the observational "require_approval" label.
        if self.mode == Mode::DryRun {
            return ApprovalResolution::observed();
        }

        let Some(approval) = &self.approval else {
            // Config validation guarantees an endpoint when require_approval is
            // reachable; defensively fail closed.
            return ApprovalResolution::refused(true, None, "approval endpoint not configured");
        };

        let remaining = approval_deadline.saturating_duration_since(self.approval_now());
        if remaining.is_zero() {
            return ApprovalResolution::refused(true, None, "approval batch deadline exceeded");
        }

        let hash = arguments_hash.unwrap_or_else(|| sha256_hex(&call.raw_args));
        let input = ApprovalInput {
            corr,
            name: &call.name,
            raw_args: &call.raw_args,
            arg_hash: &hash,
            risk,
            ns,
        };
        match self
            .resolve_approval(approval, &input, approval.timeout.min(remaining))
            .await
        {
            Ok((true, id)) => ApprovalResolution::approved(id),
            Ok((false, id)) => {
                ApprovalResolution::refused(false, id, "approval denied by endpoint")
            }
            Err(err) => match approval.fail_on_error {
                FailOnError::Reject => ApprovalResolution {
                    label: "approval_denied",
                    blocks: true,
                    fail_closed: true,
                    approval_id: None,
                    reason: Some(format!("approval endpoint error: {err}")),
                },
                FailOnError::Warn => {
                    warn_sampled!(
                        target: "ai_tool_governor",
                        tool = %call.name,
                        "approval endpoint error, failing open (warn): {err}"
                    );
                    ApprovalResolution::approved(None)
                }
                FailOnError::Allow => ApprovalResolution::approved(None),
            },
        }
    }

    /// Check the approval cache, then the webhook. Caches the fresh decision for
    /// `cache_ttl`. Returns `(allowed, approval_id)`.
    ///
    /// `timeout` is the effective per-call wait (min of configured timeout and
    /// remaining batch deadline). Dropping this future — e.g. client cancel —
    /// cancels the in-flight reqwest call.
    async fn resolve_approval(
        &self,
        approval: &ApprovalConfig,
        input: &ApprovalInput<'_>,
        timeout: Duration,
    ) -> Result<(bool, Option<String>), String> {
        // Hash a JSON array rather than a delimiter-joined string: tool/method
        // names and A2A/MCP argument JSON are not restricted from containing the
        // delimiter, so a flat `a\u{1}b` join collides `(name="n", args="x\u{1}y")`
        // with `(name="n\u{1}x", args="y")`. serde escapes control characters
        // inside each element, so distinct inputs always serialize distinctly.
        // Provider is included because it is sent to the webhook and can change
        // its decision — an approval for one provider must never be reused for
        // another. The risk is included for the same reason: an A2A method and a
        // tool that is called like it can be governed by different policies.
        // `Value::to_string` is infallible, so no fallback key is needed.
        let cache_key = sha256_hex(
            &json!([
                // Serialize the Options directly so an absent field (`null`) and
                // an explicitly-empty one (`""`) hash distinctly — the webhook
                // omits absent fields and can decide differently for each, so a
                // cached decision must not be shared across the two.
                input.corr.consumer.as_deref(),
                // The authority-qualified principal: equal subject strings
                // verified by different authorities must never share a decision.
                input.corr.principal.as_ref(),
                input.corr.proxy.as_deref(),
                input.corr.model.as_deref(),
                input.corr.provider.as_deref(),
                input.name,
                input.raw_args,
                input.risk.as_str(),
            ])
            .to_string(),
        );

        if let Some(entry) = self.approval_cache.get(&cache_key) {
            let (allowed, expiry) = *entry.value();
            drop(entry);
            if expiry > Instant::now() {
                // Cached decision — no fresh approval id.
                return Ok((allowed, None));
            }
            // Expired: remove eagerly so stale keys do not accumulate.
            self.approval_cache.remove(&cache_key);
        }

        let (allowed, approval_id) = self.call_approval(approval, input, timeout).await?;

        if approval.cache_ttl > Duration::ZERO {
            self.cache_approval(cache_key, allowed, approval.cache_ttl);
        }
        Ok((allowed, approval_id))
    }

    /// Cache a fresh approval decision for `cache_ttl`, unless the cache is
    /// full of live ones. Returns how many entries a purge visited.
    fn cache_approval(&self, cache_key: String, allowed: bool, cache_ttl: Duration) -> usize {
        // Serialize capacity check + eviction + insert behind a mutex:
        // check-then-insert on the bare DashMap is racy (N concurrent
        // resolutions can each observe `len() < MAX` and push the map past
        // the cap). This is the approval-webhook path — an outbound HTTP
        // call just completed — not the per-request proxy hot path, so a
        // mutex on the insert side is acceptable; cache READS remain
        // lock-free. A poisoned lock (a panic while held) just falls
        // through to the same bounded insert logic.
        let mut earliest_expiry = self
            .approval_cache_insert_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut visited = 0usize;
        if self.approval_cache.len() >= MAX_APPROVAL_CACHE_ENTRIES {
            // At capacity: purge expired entries, unless none can have expired
            // yet. Argument-varying clients cannot grow this map for the
            // process lifetime.
            let now = Instant::now();
            if earliest_expiry.is_none_or(|expiry| expiry <= now) {
                let mut earliest_kept: Option<Instant> = None;
                self.approval_cache.retain(|_, (_, expiry)| {
                    visited += 1;
                    let live = *expiry > now;
                    if live {
                        earliest_kept =
                            Some(earliest_kept.map_or(*expiry, |kept| kept.min(*expiry)));
                    }
                    live
                });
                *earliest_expiry = earliest_kept;
            }
        }
        // Replacing an existing key never grows the map, so allow it even
        // at capacity; only NEW keys are capped.
        if (self.approval_cache.len() < MAX_APPROVAL_CACHE_ENTRIES
            || self.approval_cache.contains_key(&cache_key))
            && let Some(expiry) = Instant::now().checked_add(cache_ttl)
        {
            *earliest_expiry = Some(earliest_expiry.map_or(expiry, |known| known.min(expiry)));
            self.approval_cache.insert(cache_key, (allowed, expiry));
        }
        // Still full of live decisions: skip caching (fail safe — only
        // costs an extra webhook call later) rather than grow unbounded.
        visited
    }

    /// POST the approval request and parse the decision.
    async fn call_approval(
        &self,
        approval: &ApprovalConfig,
        input: &ApprovalInput<'_>,
        timeout: Duration,
    ) -> Result<(bool, Option<String>), String> {
        let corr = input.corr;
        let mut body = json!({
            "request_id": corr.request_id,
            "tool_name": input.name,
            "arguments_hash": input.arg_hash,
            "risk": input.risk.as_str(),
        });
        if let Value::Object(map) = &mut body {
            if let Some(v) = &corr.consumer {
                map.insert("consumer".to_string(), json!(v));
            }
            if let Some(v) = &corr.principal {
                map.insert("principal".to_string(), v.clone());
            }
            if let Some(v) = &corr.proxy {
                map.insert("proxy".to_string(), json!(v));
            }
            if let Some(v) = &corr.model {
                map.insert("model".to_string(), json!(v));
            }
            if let Some(v) = &corr.provider {
                map.insert("provider".to_string(), json!(v));
            }
            // Raw arguments are sent only when explicitly opted in.
            if approval.include_arguments {
                map.insert("arguments".to_string(), json!(input.raw_args));
            }
        }

        let headers = approval
            .resolved_headers
            .get_or_try_init(|| async { approval.resolve_headers() })
            .await?;
        let mut request = self
            .http_client
            .get()
            .map_err(|e| format!("request failed: {e}"))?
            .post(&approval.endpoint_url)
            .timeout(timeout)
            .json(&body);
        for (name, value) in headers {
            request = request.header(name.clone(), value.clone());
        }
        // An approval endpoint that resolves back to the gateway is refused at
        // the proxy hop limit like a looping route (issue #6128).
        let request =
            crate::proxy::hop_limit::stamp_plugin_call_proxy_hops(request, corr.proxy_hops);

        let response = self
            .http_client
            .execute_redacted_tracked(
                request,
                "ai_tool_governor_approval",
                &approval.redacted_endpoint_url,
                input.ns,
            )
            .await
            .map_err(|e| format!("request failed: {e}"))?;

        if !response.status().is_success() {
            return Err(format!("endpoint returned HTTP {}", response.status()));
        }

        let response_body = read_response_body_bounded(response, MAX_APPROVAL_RESPONSE_BYTES)
            .await
            .map_err(|e| format!("response read failed: {e}"))?;
        // The approval verdict is a security decision taken from this document,
        // so a duplicate `decision` / `allow` member makes it unusable rather
        // than resolved on `serde_json`'s last-wins collapse. Approval failures
        // are already fail-closed for the caller.
        if json_dup_keys::slice_ambiguity(&response_body).is_some() {
            return Err(
                "response contains duplicate JSON object member names and is ambiguous".to_string(),
            );
        }
        let value: Value = serde_json::from_slice(&response_body)
            .map_err(|e| format!("response parse failed: {e}"))?;

        let approval_id = value
            .get("approval_id")
            .or_else(|| value.get("id"))
            .and_then(Value::as_str)
            .map(str::to_string);

        let allowed = if let Some(decision) = value.get("decision").and_then(Value::as_str) {
            decision.eq_ignore_ascii_case("allow")
                || decision.eq_ignore_ascii_case("allowed")
                || decision.eq_ignore_ascii_case("approved")
        } else if let Some(flag) = value
            .get("allow")
            .or_else(|| value.get("approved"))
            .and_then(Value::as_bool)
        {
            flag
        } else {
            return Err("response missing 'decision' / 'allow' field".to_string());
        };

        Ok((allowed, approval_id))
    }
}

// ---------------------------------------------------------------------------
// Plugin
// ---------------------------------------------------------------------------

pub struct AiToolGovernor {
    instance_id: u64,
    enabled: bool,
    inspect: InspectConfig,
    engine: Arc<GovernorEngine>,
    /// True when any tool policy uses `redact_args` — enables the response body
    /// transform on the buffered path.
    needs_response_transform: bool,
    /// This instance's key in the request-owned response-stream handoff, where
    /// the stream inspector leaves its observability batch for the mutable
    /// terminal hook. Published only for concrete streams that attached this
    /// plugin's inspector with metadata emission enabled.
    stream_handoff_key: u64,
}

type StreamMetadataCell = std::sync::Mutex<HashMap<String, String>>;
type StreamMetadataSlot = Arc<StreamMetadataCell>;

impl AiToolGovernor {
    pub fn new(config: &Value, http_client: PluginHttpClient) -> Result<Self, String> {
        let Some(config_object) = config.as_object() else {
            return Err("ai_tool_governor: config must be an object".to_string());
        };
        // Reject unknown keys before the enabled short-circuit so a disabled
        // draft cannot hide a misspelled enforcement field that becomes live
        // on the next reload that flips `enabled: true`.
        validate_config_keys(config_object)?;

        let instance_id =
            NEXT_GOVERNOR_INSTANCE_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let approval_cache_shard_amount = http_client.pool_shard_amount();

        let enabled = optional_bool(config, "enabled")?.unwrap_or(true);
        if !enabled {
            let engine = GovernorEngine {
                mode: Mode::Enforce,
                default_action: DefaultAction::Allow,
                unknown_shape_action: UnknownShapeAction::Deny,
                tools: HashMap::new(),
                a2a_keys: HashMap::new(),
                tool_globs: Vec::new(),
                approval: None,
                response: ResponseConfig {
                    deny_status_code: DEFAULT_DENY_STATUS,
                    redaction_placeholder: DEFAULT_REDACTION_PLACEHOLDER.to_string(),
                    streaming_deny_event: true,
                },
                observability: ObservabilityConfig {
                    emit_metadata: true,
                    hash_arguments: true,
                    max_argument_log_bytes: 0,
                },
                http_client,
                approval_cache: DashMap::with_shard_amount(approval_cache_shard_amount),
                approval_cache_insert_lock: std::sync::Mutex::new(None),
                approval_clock_offset_ms: AtomicU64::new(0),
            };
            return Ok(Self {
                instance_id,
                enabled: false,
                inspect: InspectConfig {
                    request_tool_definitions: false,
                    response_tool_calls: false,
                    streaming_response_tool_calls: false,
                    mcp_tool_calls: false,
                    a2a_methods: false,
                },
                engine: Arc::new(engine),
                needs_response_transform: false,
                stream_handoff_key: allocate_response_stream_handoff_id(),
            });
        }

        let mode = match optional_string(config, "mode")?.unwrap_or("enforce") {
            "enforce" => Mode::Enforce,
            "dry_run" => Mode::DryRun,
            other => {
                return Err(format!(
                    "ai_tool_governor: `mode` must be one of `enforce` or `dry_run`, got {other:?}"
                ));
            }
        };

        let default_action = match optional_string(config, "default_action")?.unwrap_or("deny") {
            "allow" => DefaultAction::Allow,
            "deny" => DefaultAction::Deny,
            "require_approval" => DefaultAction::RequireApproval,
            other => {
                return Err(format!(
                    "ai_tool_governor: `default_action` must be one of `allow`, `deny`, or `require_approval`, got {other:?}"
                ));
            }
        };

        // Fail closed by default on an AI completion whose tool-call shape this
        // plugin cannot read. `allow` is the documented, loud opt-out: it still
        // records the `unrecognized_tool_call_shape` observation, so the traffic
        // is forwarded knowingly rather than silently.
        let unknown_shape_action = match optional_string(config, "unknown_shape_action")?
            .unwrap_or("deny")
        {
            "deny" => UnknownShapeAction::Deny,
            "allow" => UnknownShapeAction::Allow,
            other => {
                return Err(format!(
                    "ai_tool_governor: `unknown_shape_action` must be one of `deny` or `allow`, got {other:?}"
                ));
            }
        };

        let inspect = parse_inspect(config)?;

        // Parse tool policies.
        let mut tools: HashMap<String, ToolPolicy> = HashMap::new();
        let mut a2a_keys: HashMap<&'static str, String> = HashMap::new();
        let mut tool_globs: Vec<ToolGlob> = Vec::new();
        let mut any_require_approval = default_action == DefaultAction::RequireApproval;
        let mut needs_response_transform = false;
        if let Some(map) = optional_object(config, "tools")? {
            for (name, spec) in map {
                if name.is_empty() {
                    return Err("ai_tool_governor: tool names must not be empty".to_string());
                }
                // A key containing `*` is a glob policy. Exact keys always win
                // over globs; among globs the most specific match wins (see
                // `tool_glob_specificity_order`). A glob needs no note of its
                // A2A method: `GovernorEngine::policy_for_call` tries every name.
                if name.contains('*') {
                    if name.len() > MAX_TOOL_GLOB_KEY_BYTES {
                        return Err(format!(
                            "ai_tool_governor: glob tool keys must be <= {MAX_TOOL_GLOB_KEY_BYTES} UTF-8 bytes"
                        ));
                    }
                    if tool_globs.len() >= MAX_TOOL_GLOB_KEYS {
                        return Err(format!(
                            "ai_tool_governor: at most {MAX_TOOL_GLOB_KEYS} glob tool keys are allowed"
                        ));
                    }
                    let policy = parse_tool_policy(name, spec)?;
                    if policy.action == ToolAction::RequireApproval {
                        any_require_approval = true;
                    }
                    if policy.action == ToolAction::RedactArgs {
                        needs_response_transform = true;
                    }
                    tool_globs.push(ToolGlob {
                        pattern: name.clone(),
                        policy,
                    });
                    continue;
                }
                // A2A request extraction uses the gateway's canonical method
                // names. Retain the raw key, and note a configured PascalCase
                // A2A alias under its canonical name so an explicit alias policy
                // cannot become unreachable. The note is kept apart from the
                // policies: a tool of another surface that is called like the
                // method is governed by its own name.
                // Reject ambiguous duplicate spellings rather than choosing a
                // policy based on JSON map iteration order.
                let canonical_a2a_alias = if inspect.a2a_methods {
                    super::a2a_gateway::canonical_a2a_method(name)
                } else {
                    None
                }
                .filter(|canonical| *canonical != name);
                if let Some(canonical) = canonical_a2a_alias
                    && (map.contains_key(canonical) || a2a_keys.contains_key(canonical))
                {
                    return Err(format!(
                        "ai_tool_governor: A2A tool policy alias {name:?} conflicts with canonical method {canonical:?}"
                    ));
                }
                let policy = parse_tool_policy(name, spec)?;
                if policy.action == ToolAction::RequireApproval {
                    any_require_approval = true;
                }
                if policy.action == ToolAction::RedactArgs {
                    needs_response_transform = true;
                }
                tools.insert(name.clone(), policy);
                if let Some(canonical) = canonical_a2a_alias {
                    a2a_keys.insert(canonical, name.clone());
                }
            }
        }

        // At least one inspection surface must be enabled.
        if !inspect.request_tool_definitions
            && !inspect.response_tool_calls
            && !inspect.streaming_response_tool_calls
            && !inspect.mcp_tool_calls
            && !inspect.a2a_methods
        {
            return Err(
                "ai_tool_governor: at least one `inspect.*` surface must be enabled".to_string(),
            );
        }

        tool_globs.sort_by(|a, b| tool_glob_specificity_order(&a.pattern, &b.pattern));

        // A configuration that governs nothing is a no-op. `tools` may be empty
        // only when `default_action` itself governs (deny / require_approval).
        if tools.is_empty() && tool_globs.is_empty() && default_action == DefaultAction::Allow {
            return Err(
                "ai_tool_governor: no tool policies configured and `default_action` is `allow` — plugin would have no effect"
                    .to_string(),
            );
        }

        // Approval endpoint is required only when a concrete-call inspection
        // surface can reach `require_approval`. Definition-only inspection
        // handles that action as a name-only block and never calls the webhook.
        let approval = parse_approval(config, http_client.backend_allow_ips())?;
        if mode == Mode::Enforce
            && any_require_approval
            && inspect.any_approval_capable_surface()
            && approval.is_none()
        {
            return Err(
                "ai_tool_governor: `approval.endpoint_url` is required when any policy uses `require_approval`"
                    .to_string(),
            );
        }

        let response = parse_response(config)?;
        let observability = parse_observability(config)?;

        let engine = GovernorEngine {
            mode,
            default_action,
            unknown_shape_action,
            tools,
            a2a_keys,
            tool_globs,
            approval,
            response,
            observability,
            http_client,
            approval_cache: DashMap::with_shard_amount(approval_cache_shard_amount),
            approval_cache_insert_lock: std::sync::Mutex::new(None),
            approval_clock_offset_ms: AtomicU64::new(0),
        };

        Ok(Self {
            instance_id,
            enabled,
            inspect,
            engine: Arc::new(engine),
            needs_response_transform,
            stream_handoff_key: allocate_response_stream_handoff_id(),
        })
    }

    fn correlation(
        &self,
        ctx: &RequestContext,
        model: Option<String>,
        provider: Option<&str>,
    ) -> CorrelationMeta {
        let request_id = ctx
            .canonical_correlation_id()
            .or_else(|| {
                ctx.metadata
                    .get(super::REQUEST_ID_METADATA_KEY)
                    .map(String::as_str)
                    .filter(|value| !value.is_empty())
            })
            .unwrap_or_default();
        CorrelationMeta {
            request_id: request_id.to_string(),
            consumer: ctx.effective_identity().map(str::to_string),
            principal: correlation_principal(ctx),
            caller: ctx.identified_consumer.clone(),
            proxy: ctx
                .matched_proxy
                .as_ref()
                .map(|p| p.name.clone().unwrap_or_else(|| p.id.clone())),
            model,
            provider: provider.map(str::to_string),
            proxy_hops: crate::proxy::hop_limit::plugin_call_proxy_hops(ctx),
        }
    }

    /// Resolve the serving provider for a buffered response. `ai_federation`
    /// normalizes provider-native responses to OpenAI shape while recording the
    /// real provider in metadata, so prefer that over body-shape detection —
    /// otherwise an Anthropic/Gemini response reports `openai` and a
    /// provider-specific approval decision (or cache entry) is made for the
    /// wrong provider. The unique configured provider name
    /// (`ai_federation_provider`, then `ai_stream_router.provider`) is
    /// preferred over `ai_provider` (the coarse provider type) so two
    /// providers of the same type do not share an approval decision.
    fn resolve_response_provider(&self, ctx: &RequestContext, json: &Value) -> Option<String> {
        federation_provider(ctx)
            .or_else(|| detect_response_provider(json).map(|p| p.as_str().to_string()))
    }

    /// Whether a buffered (non-SSE) JSON response body should be governed for
    /// this request. Explicit `response_tool_calls` always governs; a
    /// streaming-only config governs the JSON body ONLY when the request was
    /// itself streaming (the SSE fallback), so a normal non-streaming response
    /// is not inspected/rejected when buffered response inspection was disabled.
    fn governs_buffered_json(&self, ctx: &RequestContext) -> bool {
        self.inspect.response_tool_calls
            || (self.inspect.streaming_response_tool_calls && request_is_streaming(ctx))
    }

    /// [`Self::governs_buffered_json`], extended to a body that is itself a
    /// stream. A stream of JSON records is the streaming surface of a provider
    /// that does not use SSE, and the request need not have asked for it (the
    /// Ollama API streams by default), so a streaming-only config governs it
    /// whatever the request said. `body` is the decoded representation when the
    /// caller has one.
    fn governs_json_body(&self, ctx: &RequestContext, content_type: &str, body: &[u8]) -> bool {
        self.governs_buffered_json(ctx)
            || (self.inspect.streaming_response_tool_calls
                && (is_json_records_media_type(content_type)
                    || (body.len() <= MAX_PARSE_BYTES
                        && is_json_record_stream(content_type, body))))
    }

    fn response_hash<'a>(&self, ctx: &'a RequestContext) -> Option<&'a str> {
        ctx.plugin_state()
            .and_then(|state| {
                state
                    .ai_tool_governor_response_hashes
                    .get(&self.instance_id)
            })
            .map(String::as_str)
    }

    fn set_response_hash(&self, ctx: &mut RequestContext, hash: String) {
        ctx.plugin_state_mut()
            .ai_tool_governor_response_hashes
            .insert(self.instance_id, hash);
    }

    fn clear_response_hash(&self, ctx: &mut RequestContext) {
        if let Some(state) = ctx.plugin_state_opt_mut() {
            state
                .ai_tool_governor_response_hashes
                .remove(&self.instance_id);
        }
    }

    fn request_hash<'a>(&self, ctx: &'a RequestContext) -> Option<&'a str> {
        ctx.plugin_state()
            .and_then(|state| state.ai_tool_governor_request_hashes.get(&self.instance_id))
            .map(String::as_str)
    }

    fn set_request_hash(&self, ctx: &mut RequestContext, hash: String) {
        ctx.plugin_state_mut()
            .ai_tool_governor_request_hashes
            .insert(self.instance_id, hash);
    }

    /// Identity used by the post-transform response re-check. Approval-capable
    /// calls retain every approval-cache correlation field so a model/provider
    /// rewrite requires a fresh decision. `redact_args` is deterministic and
    /// does not consult those fields, so its already-redacted identity remains
    /// stable when a later transform changes only model/provider metadata.
    ///
    /// `context` is [`correlation_digest`] of the response.
    fn governed_call_identity_hash(&self, context: &str, call: &ToolCall) -> String {
        if self
            .engine
            .policy_for_call(call)
            .is_some_and(|(_, policy)| policy.action == ToolAction::RedactArgs)
        {
            deterministic_call_identity_hash(call)
        } else {
            correlated_call_identity_hash(context, call)
        }
    }

    /// Record governed response calls as a multiset for the final re-check.
    fn record_governed_calls(
        &self,
        ctx: &mut RequestContext,
        corr: &CorrelationMeta,
        calls: &[ToolCall],
    ) {
        let context = correlation_digest(corr);
        let identities: Vec<String> = calls
            .iter()
            .map(|call| self.governed_call_identity_hash(&context, call))
            .collect();
        record_governed_identities(ctx, self.instance_id, &identities);
    }

    /// Whether a request label declares a JSON document this instance governs:
    /// an ordinary JSON media type, or JSON-RPC's registered-in-practice one
    /// where an MCP/A2A surface is on (the gateways accept it).
    ///
    /// A declared body is governed as it stands, so one that is not readable
    /// JSON is uninspectable. Under any other label, or none, the label says
    /// nothing a server is bound by: the body is sniffed
    /// (`json_sniff::sniffed_body_may_be_json`) and governed the same way once
    /// it may be a JSON document. Forms, prose, uploads and genuine gRPC-Web
    /// frames are released.
    fn declares_governed_json(&self, content_type: Option<&str>) -> bool {
        content_type.is_some_and(|content_type| {
            is_governable_json_request_content_type(content_type)
                || ((self.inspect.mcp_tool_calls || self.inspect.a2a_methods)
                    && is_json_rpc_content_type(content_type))
        })
    }

    /// Write aggregate decision metadata onto the request context.
    fn write_metadata(&self, ctx: &mut RequestContext, batch: &BatchDecision) {
        Self::write_metadata_into(&self.engine, &mut ctx.metadata, batch);
    }

    /// Report tools whose arguments the response transform redacted although
    /// `on_response_body` saw other arguments. The final re-check reads the
    /// redacted form, so no later batch can report them.
    fn write_transform_redactions(&self, ctx: &mut RequestContext, tools: &[&str]) {
        if tools.is_empty() || !self.engine.observability.emit_metadata {
            return;
        }
        let m = &mut ctx.metadata;
        let previous_rank = m
            .get("ai_tool_governor.decision")
            .map_or(0, |label| label_rank(label));
        // The re-check of an otherwise clean response then adds to the ledger
        // instead of starting a new one.
        set_decision_metadata(m, "allow");
        set_ranked_csv_metadata(
            m,
            "ai_tool_governor.redacted_tools",
            previous_rank,
            label_rank("allow"),
            tools,
        );
    }

    /// Shared buffered/streaming metadata formatter. Streaming inspectors write
    /// into an inspector-owned slot, then the terminal hook merges that slot
    /// into `ctx.metadata`; keeping the formatter shared prevents observability
    /// config or key-shape drift between the two paths.
    fn write_metadata_into<MS: std::hash::BuildHasher>(
        engine: &GovernorEngine,
        m: &mut HashMap<String, String, MS>,
        batch: &BatchDecision,
    ) {
        let obs = engine.observability;
        if !obs.emit_metadata {
            return;
        }
        m.insert("ai_tool_governor.enabled".to_string(), "true".to_string());
        m.insert(
            "ai_tool_governor.mode".to_string(),
            engine.mode.as_str().to_string(),
        );
        // Sticky aggregate: an earlier surface's `deny` in one request/response
        // is never downgraded by this batch's `allow` (see `set_decision_metadata`).
        // Keep the tool-name list aligned with that highest-severity decision:
        // a later allowed MCP/A2A call must not replace the denied definition's
        // name and leave logs saying only `decision=deny` with an allowed tool.
        let previous_rank = m
            .get("ai_tool_governor.decision")
            .map(|value| label_rank(value))
            .unwrap_or(0);
        let batch_rank = label_rank(batch.overall_label);
        set_decision_metadata(m, batch.overall_label);

        let tool_names: Vec<&str> = batch.per_call.iter().map(|c| c.name.as_str()).collect();
        set_ranked_csv_metadata(
            m,
            "ai_tool_governor.tool_names",
            previous_rank,
            batch_rank,
            &tool_names,
        );

        set_ranked_risk_metadata(m, previous_rank, batch_rank, batch.max_risk);

        let policy_ids: Vec<&str> = batch
            .per_call
            .iter()
            .filter_map(|c| c.policy_id.as_deref())
            .collect();
        set_ranked_csv_metadata(
            m,
            "ai_tool_governor.policy_ids",
            previous_rank,
            batch_rank,
            &policy_ids,
        );

        let approval_ids: Vec<&str> = batch
            .per_call
            .iter()
            .filter_map(|c| c.approval_id.as_deref())
            .collect();
        set_ranked_csv_metadata(
            m,
            "ai_tool_governor.approval_id",
            previous_rank,
            batch_rank,
            &approval_ids,
        );

        let hashes: Vec<&str> = if obs.hash_arguments {
            batch
                .per_call
                .iter()
                .filter_map(|c| c.arguments_hash.as_deref())
                .collect()
        } else {
            Vec::new()
        };
        set_ranked_csv_metadata(
            m,
            "ai_tool_governor.arguments_hashes",
            previous_rank,
            batch_rank,
            &hashes,
        );

        let redacted: Vec<&str> = batch
            .per_call
            .iter()
            .filter(|c| !c.redact_patterns.is_empty())
            .map(|c| c.name.as_str())
            .collect();
        set_ranked_csv_metadata(
            m,
            "ai_tool_governor.redacted_tools",
            previous_rank,
            batch_rank,
            &redacted,
        );
    }

    fn write_uninspectable_metadata_into<MS: std::hash::BuildHasher>(
        engine: &GovernorEngine,
        metadata: &mut HashMap<String, String, MS>,
    ) {
        if !engine.observability.emit_metadata {
            return;
        }
        metadata.insert("ai_tool_governor.enabled".to_string(), "true".to_string());
        metadata.insert(
            "ai_tool_governor.mode".to_string(),
            engine.mode.as_str().to_string(),
        );
        set_decision_metadata(metadata, "deny");
    }

    /// Dry-run observation for duplicate-key ambiguity: forward traffic, but
    /// positively record a sanitized fixed-cardinality finding. Uses
    /// `decision=dry_run` (never `deny`) so logs cannot claim the bytes were
    /// blocked, and reuses [`set_decision_metadata`] so a stronger earlier
    /// decision from another surface/instance is not erased.
    fn write_ambiguity_observation_into<MS: std::hash::BuildHasher>(
        engine: &GovernorEngine,
        metadata: &mut HashMap<String, String, MS>,
    ) {
        // This label describes observation without enforcement and is valid
        // only for global dry-run mode. In particular, an enforce-mode plugin
        // configured for streaming-response inspection only may tentatively
        // scan an ambiguous request to choose a safe dispatch path, but that
        // request is outside its governance surface and must not be mislabeled
        // as a dry-run policy decision.
        if engine.mode != Mode::DryRun || !engine.observability.emit_metadata {
            return;
        }
        metadata.insert("ai_tool_governor.enabled".to_string(), "true".to_string());
        metadata.insert(
            "ai_tool_governor.mode".to_string(),
            engine.mode.as_str().to_string(),
        );
        set_decision_metadata(metadata, "dry_run");
        // Sticky single label: multiple ambiguous events must not grow
        // metadata cardinality or retain distinct reason strings.
        metadata
            .entry(UNINSPECTABLE_REASON_KEY.to_string())
            .or_insert_with(|| AMBIGUITY_OBSERVATION_REASON.to_string());
    }

    /// Record that a governed payload carried a provider tool-call shape this
    /// plugin cannot read.
    ///
    /// Written in BOTH postures — the `unknown_shape_action: "deny"` dry-run
    /// forward and the `"allow"` opt-out — so an unrecognized shape is never
    /// silently permitted. Deliberately does NOT touch `decision`: the bytes
    /// were not evaluated against policy, so neither `allow` nor `deny` would
    /// be a truthful label. The reason label is fixed-cardinality and never
    /// echoes body, provider, model, tool, or backend-controlled bytes.
    fn write_unrecognized_shape_observation_into<MS: std::hash::BuildHasher>(
        engine: &GovernorEngine,
        metadata: &mut HashMap<String, String, MS>,
    ) {
        if !engine.observability.emit_metadata {
            return;
        }
        metadata.insert("ai_tool_governor.enabled".to_string(), "true".to_string());
        metadata.insert(
            "ai_tool_governor.mode".to_string(),
            engine.mode.as_str().to_string(),
        );
        // Sticky single label: repeated unrecognized bodies on one request must
        // not grow metadata cardinality.
        metadata
            .entry(UNINSPECTABLE_REASON_KEY.to_string())
            .or_insert_with(|| UNRECOGNIZED_SHAPE_OBSERVATION.to_string());
    }

    /// Screen a buffered response extraction before governance runs.
    ///
    /// Returns `Some(result)` when the body was never governable, keeping the
    /// two causes distinct:
    /// - a tool call was FOUND but cannot be policy-checked (always
    ///   ungovernable, exactly as before);
    /// - NO call was extracted although the body carries a live tool-call
    ///   marker ([`body_carries_tool_call_marker`]), so `calls.is_empty()` is
    ///   an EXTRACTION FAILURE — a provider shape this plugin cannot read —
    ///   rather than proof the response carries no tool call.
    ///
    /// `None` means "parsed, and governance may proceed" — the ONLY path on
    /// which policy gets to allow. The unrecognized case records its sanitized
    /// observation before returning under either posture, so the
    /// `unknown_shape_action: "allow"` opt-out forwards knowingly instead of
    /// silently.
    fn screen_response_extract(
        &self,
        ctx: &mut RequestContext,
        json: &Value,
        extract: &ResponseToolCallExtract,
    ) -> Option<PluginResult> {
        if extract.ungovernable {
            let reason = if extract.args_ambiguous() {
                AMBIGUOUS_TOOL_ARGUMENTS
            } else {
                "response contains a tool call that cannot be policy-checked (missing or non-string name, or ambiguous arguments)"
            };
            return Some(self.uninspectable_governed_response(ctx, reason));
        }
        // A body with no tool surface at all (ordinary REST JSON on a shared
        // proxy, an embeddings/moderations payload, a content-only completion)
        // stays out of scope in both postures — the same scoping the documented
        // "unparseable JSON response is forwarded" limitation uses. When calls
        // WERE extracted, the backstop still covers a marker in a location no
        // extractor read (a second call a normalizing client may honor).
        if !extract.leaves_marker_unread(json) {
            return None;
        }
        Self::write_unrecognized_shape_observation_into(&self.engine, &mut ctx.metadata);
        if self.engine.unknown_shape_action == UnknownShapeAction::Allow {
            return None;
        }
        Some(self.uninspectable_governed_response(ctx, UNRECOGNIZED_RESPONSE_SHAPE))
    }

    /// Whether some backends read a member that this plugin does not, because
    /// its name is a known one in another letter case.
    fn has_case_conflict(&self, json: &Value) -> bool {
        // Without `a2a_methods`, only `tools/call` is governed; with it, every
        // JSON-RPC method is.
        let json_rpc = if self.inspect.a2a_methods {
            mcp_jsonrpc::has_case_variant_call(json, |_| true)
        } else {
            self.inspect.mcp_tool_calls && mcp_jsonrpc::has_case_variant_tool_call(json)
        };
        json_rpc
            || ((self.inspect.request_tool_definitions
                || self.inspect.streaming_response_tool_calls)
                && request_case_conflict(json).is_some())
    }

    /// Why some backends read another request than this plugin does, or `None`
    /// when they all read the same one.
    fn request_ambiguity(&self, json: &Value) -> Option<&'static str> {
        if self.has_case_conflict(json) {
            return Some(AMBIGUOUS_REQUEST_MEMBER_CASE);
        }
        (self.inspect.request_tool_definitions && replaces_request_members(json))
            .then_some(REPLACED_REQUEST_MEMBER)
    }

    /// True when `reason` is one of the fixed ambiguity strings
    /// (not a generic uninspectable cause such as encoding or size).
    fn is_ambiguity_reason(reason: &str) -> bool {
        reason == AMBIGUOUS_REQUEST_JSON
            || reason == AMBIGUOUS_REQUEST_MEMBER_CASE
            || reason == REPLACED_REQUEST_MEMBER
            || reason == AMBIGUOUS_RESPONSE_JSON
            || reason == AMBIGUOUS_TOOL_ARGUMENTS
    }

    fn merge_stream_metadata<MS: std::hash::BuildHasher>(
        target: &mut HashMap<String, String, MS>,
        source: &HashMap<String, String>,
    ) {
        // Observation keys are merged BEFORE the decision gate (issue #4232).
        // `write_unrecognized_shape_observation_into` deliberately records
        // `enabled` + `uninspectable_reason` and sets NO `decision`, so an
        // early return on a missing decision dropped the unknown-shape
        // observation on the streaming path — it never reached `ctx.metadata`,
        // the transaction summary, or any logging sink. That made the
        // documented "an uninspectable payload is never silent" guarantee
        // false for exactly the `unknown_shape_action: "allow"` case that
        // forwards the body. The buffered path was unaffected because it
        // writes into `ctx.metadata` directly.
        if let Some(enabled) = source.get("ai_tool_governor.enabled") {
            target.insert("ai_tool_governor.enabled".to_string(), enabled.clone());
        }
        if let Some(mode) = source.get("ai_tool_governor.mode") {
            target.insert("ai_tool_governor.mode".to_string(), mode.clone());
        }
        // Preserve the fixed ambiguity observation even when a higher-rank
        // decision from another surface wins the sticky merge below.
        if let Some(reason) = source.get(UNINSPECTABLE_REASON_KEY) {
            target
                .entry(UNINSPECTABLE_REASON_KEY.to_string())
                .or_insert_with(|| reason.clone());
        }
        // The per-stream slot enforces the ledger caps while the stream runs,
        // and the decision-scoped merge below re-applies them as the slot folds
        // into `ctx.metadata`. Carry the slot's own tally across so a capped
        // stream ledger stays visibly incomplete in the transaction summary.
        if let Some(omitted) = source
            .get(OBSERVATIONS_OMITTED_KEY)
            .and_then(|value| value.parse::<u64>().ok())
        {
            record_omitted_observations(target, omitted);
        }

        // An observation-only batch carries no decision and must not fabricate
        // one: the remaining merge below is decision-scoped.
        let Some(label) = source.get("ai_tool_governor.decision") else {
            return;
        };

        let previous_rank = target
            .get("ai_tool_governor.decision")
            .map(|value| label_rank(value))
            .unwrap_or(0);
        let batch_rank = label_rank(label);
        set_decision_metadata(target, label);
        for key in [
            "ai_tool_governor.tool_names",
            "ai_tool_governor.policy_ids",
            "ai_tool_governor.approval_id",
            "ai_tool_governor.arguments_hashes",
            "ai_tool_governor.redacted_tools",
        ] {
            let values: Vec<&str> = source
                .get(key)
                .map(|value| value.split(',').filter(|value| !value.is_empty()).collect())
                .unwrap_or_default();
            set_ranked_csv_metadata(target, key, previous_rank, batch_rank, &values);
        }
        if let Some(risk) = source
            .get("ai_tool_governor.risk")
            .and_then(|value| RiskLevel::from_str(value))
        {
            set_ranked_risk_metadata(target, previous_rank, batch_rank, risk);
        }
    }

    fn reject(&self, batch: &BatchDecision) -> PluginResult {
        let reason = batch
            .deny_reason
            .clone()
            .unwrap_or_else(|| "tool call blocked by policy".to_string());
        PluginResult::Reject {
            status_code: if batch.fail_closed {
                UNINSPECTABLE_STATUS
            } else {
                self.engine.response.deny_status_code
            },
            body: format!(
                r#"{{"error":"AI tool call blocked by ai_tool_governor policy","decision":"{}","detail":"{}"}}"#,
                batch.overall_label,
                escape_json_string(&reason),
            ),
            headers: HashMap::new(),
        }
    }

    /// Reject a request/response body this plugin is configured to govern but
    /// cannot inspect (encoded, oversized, non-UTF-8, or unparseable). Only
    /// called in `enforce` mode — forwarding an uninspectable governed body
    /// would let padding/encoding smuggle a denied call past policy.
    fn reject_uninspectable(
        &self,
        ctx: &mut RequestContext,
        surface: &str,
        reason: &str,
    ) -> PluginResult {
        Self::write_uninspectable_metadata_into(&self.engine, &mut ctx.metadata);
        PluginResult::Reject {
            status_code: UNINSPECTABLE_STATUS,
            body: format!(
                r#"{{"error":"ai_tool_governor: {} cannot be inspected","decision":"deny","detail":"{}"}}"#,
                escape_json_string(surface),
                escape_json_string(reason),
            ),
            headers: HashMap::new(),
        }
    }

    /// Fail closed when any governed request call's `arguments` arrived as a
    /// JSON string whose content carries duplicate object member names.
    ///
    /// The enclosing body screen cannot see inside a JSON string, so this is the
    /// request-side mirror of the ungovernable-call posture the response and
    /// streaming paths already apply: enforce rejects before the bytes reach the
    /// backend; dry-run forwards while recording a sanitized observation so
    /// audit mode never disrupts traffic and never claims enforcement.
    fn ambiguous_args_rejection(
        &self,
        ctx: &mut RequestContext,
        calls: &[ToolCall],
    ) -> Option<PluginResult> {
        if !calls.iter().any(|call| call.args_ambiguous) {
            return None;
        }
        if self.engine.mode == Mode::Enforce {
            return Some(self.reject_uninspectable(ctx, "request body", AMBIGUOUS_TOOL_ARGUMENTS));
        }
        Self::write_ambiguity_observation_into(&self.engine, &mut ctx.metadata);
        None
    }

    /// Governs a decoded request body's MCP/A2A tool calls and tool definitions.
    async fn govern_request(&self, ctx: &mut RequestContext, json: &Value) -> PluginResult {
        // JSON-RPC batch envelope (`[{"method":"tools/call",...}, ...]`): govern
        // every batched MCP/A2A call so batching cannot bypass the same policy
        // the backend will execute per entry.
        if let Some(entries) = json.as_array() {
            if !self.inspect.mcp_tool_calls && !self.inspect.a2a_methods {
                return PluginResult::Continue;
            }
            let mut calls = Vec::new();
            let mut malformed_mcp_call = false;
            for entry in entries {
                if self.inspect.mcp_tool_calls {
                    match extract_mcp_tool_call_for_policy(entry, ctx) {
                        McpToolCallExtraction::Call(call) => {
                            calls.push(call);
                            continue;
                        }
                        McpToolCallExtraction::Malformed => malformed_mcp_call = true,
                        McpToolCallExtraction::Absent => {}
                    }
                }
                if self.inspect.a2a_methods
                    && let Some(call) = extract_a2a_method(entry)
                {
                    calls.push(call);
                }
            }
            if malformed_mcp_call && self.engine.mode == Mode::Enforce {
                return self.reject_uninspectable(
                    ctx,
                    "request body",
                    "request contains an MCP tools/call whose name cannot be policy-checked",
                );
            }
            if calls.is_empty() {
                return PluginResult::Continue;
            }
            if let Some(rejection) = self.ambiguous_args_rejection(ctx, &calls) {
                return rejection;
            }
            let corr = self.correlation(ctx, None, None);
            // Request path: no `transform_request_body` hook exists to rewrite
            // arguments, so a `redact_args` match fails closed instead of
            // forwarding the secret to the backend.
            let batch = self
                .engine
                .govern_calls(&corr, &calls, &ctx.plugin_http_call_ns, true)
                .await;
            self.write_metadata(ctx, &batch);
            if batch.enforce_blocks {
                return self.reject(&batch);
            }
            return PluginResult::Continue;
        }

        let corr = self.correlation(ctx, request_model(json), None);

        // 1. Client tool definitions exposed to the model.
        if self.inspect.request_tool_definitions {
            let definitions = extract_request_tool_definitions(json);
            // A definition entry no known provider shape can name is not a
            // silent no-op: policy is keyed by name, so the entry was never
            // checked. Fail closed in enforce, record and forward in dry-run —
            // the same posture the response and streaming surfaces take.
            if definitions.ungovernable {
                if self.engine.mode == Mode::Enforce {
                    return self.reject_uninspectable(
                        ctx,
                        "request body",
                        "request exposes a tool definition whose name cannot be policy-checked",
                    );
                }
                Self::write_unrecognized_shape_observation_into(&self.engine, &mut ctx.metadata);
            }
            let mut denied = Vec::new();
            let mut dry_run = Vec::new();
            let caller = ctx.identified_consumer.clone();
            for defined in definitions.names {
                match self.engine.definition_outcome(defined, caller.as_deref()) {
                    DefinitionOutcome::Deny(risk) => denied.push((defined.name, risk)),
                    DefinitionOutcome::DryRun(risk) => dry_run.push((defined.name, risk)),
                    DefinitionOutcome::Allow => {}
                }
            }
            if !denied.is_empty() {
                self.write_definition_metadata(ctx, "deny", &denied);
                if self.engine.mode == Mode::Enforce {
                    // A name can be refused in several roles, as a tool and as a
                    // tool of an MCP server for instance.
                    let mut listed = HashSet::new();
                    return PluginResult::Reject {
                        status_code: self.engine.response.deny_status_code,
                        body: format!(
                            r#"{{"error":"ai_tool_governor: request exposes disallowed tool definitions","decision":"deny","tools":[{}]}}"#,
                            denied
                                .iter()
                                .filter(|(name, _)| listed.insert(*name))
                                .map(|(name, _)| format!("\"{}\"", escape_json_string(name)))
                                .collect::<Vec<_>>()
                                .join(","),
                        ),
                        headers: HashMap::new(),
                    };
                }
            } else if !dry_run.is_empty() {
                self.write_definition_metadata(ctx, "dry_run", &dry_run);
            }
        }

        // 2. MCP tools/call (direct JSON-RPC body parsing).
        if self.inspect.mcp_tool_calls {
            match extract_mcp_tool_call_for_policy(json, ctx) {
                McpToolCallExtraction::Call(call) => {
                    if let Some(rejection) =
                        self.ambiguous_args_rejection(ctx, std::slice::from_ref(&call))
                    {
                        return rejection;
                    }
                    let batch = self
                        .engine
                        .govern_calls(&corr, &[call], &ctx.plugin_http_call_ns, true)
                        .await;
                    self.write_metadata(ctx, &batch);
                    if batch.enforce_blocks {
                        return self.reject(&batch);
                    }
                }
                McpToolCallExtraction::Malformed if self.engine.mode == Mode::Enforce => {
                    return self.reject_uninspectable(
                        ctx,
                        "request body",
                        "request contains an MCP tools/call whose name cannot be policy-checked",
                    );
                }
                McpToolCallExtraction::Malformed | McpToolCallExtraction::Absent => {}
            }
        }

        // 3. A2A JSON-RPC method policy.
        if self.inspect.a2a_methods
            && let Some(call) = extract_a2a_method(json)
        {
            if let Some(rejection) = self.ambiguous_args_rejection(ctx, std::slice::from_ref(&call))
            {
                return rejection;
            }
            let batch = self
                .engine
                .govern_calls(&corr, &[call], &ctx.plugin_http_call_ns, true)
                .await;
            self.write_metadata(ctx, &batch);
            if batch.enforce_blocks {
                return self.reject(&batch);
            }
        }

        PluginResult::Continue
    }

    fn write_definition_metadata(
        &self,
        ctx: &mut RequestContext,
        label: &'static str,
        definitions: &[(&str, RiskLevel)],
    ) {
        if !self.engine.observability.emit_metadata {
            return;
        }
        let m = &mut ctx.metadata;
        m.insert("ai_tool_governor.enabled".to_string(), "true".to_string());
        m.insert(
            "ai_tool_governor.mode".to_string(),
            self.engine.mode.as_str().to_string(),
        );
        let previous_rank = m
            .get("ai_tool_governor.decision")
            .map(|value| label_rank(value))
            .unwrap_or(0);
        let decision_rank = label_rank(label);
        set_decision_metadata(m, label);
        let definition_names: Vec<&str> = definitions.iter().map(|(name, _)| *name).collect();
        set_ranked_csv_metadata(
            m,
            "ai_tool_governor.tool_names",
            previous_rank,
            decision_rank,
            &definition_names,
        );
        let max_risk = definitions
            .iter()
            .map(|(_, risk)| *risk)
            .max()
            .unwrap_or(RiskLevel::Low);
        set_ranked_risk_metadata(m, previous_rank, decision_rank, max_risk);

        // A definition decision has no concrete-call correlation metadata. If
        // it upgrades an earlier weaker decision, clear every decision-aligned
        // field from that weaker call; at equal severity, the ranked helper
        // preserves metadata emitted by sibling surfaces.
        for key in [
            "ai_tool_governor.policy_ids",
            "ai_tool_governor.approval_id",
            "ai_tool_governor.arguments_hashes",
            "ai_tool_governor.redacted_tools",
        ] {
            set_ranked_csv_metadata(m, key, previous_rank, decision_rank, &[]);
        }
    }

    /// Redact `redact_args` matches in a buffered response body. Deterministic
    /// (no approval), so it runs standalone on the transform path.
    ///
    /// `redaction_memos` carries successful rewrites already computed during
    /// governance preflight (aggregate-capped at [`MAX_PARSE_BYTES`]). Hits
    /// reuse that exact string; misses fall back to a fresh `redact_arguments`
    /// for shapes that were not preflighted.
    fn redact_response(
        &self,
        json: &mut Value,
        redaction_memos: Option<&HashMap<String, String>>,
    ) -> RedactTransform {
        let mut modified = false;
        // Cap the aggregate owned strings installed into the parsed response.
        // Per-call bounds alone would still allow 64 individually valid
        // redactions to retain hundreds of MiB before serialization.
        let mut redacted_argument_bytes = 0usize;
        if let Some(choices) = json.get_mut("choices").and_then(Value::as_array_mut) {
            for choice in choices.iter_mut() {
                let Some(message) = choice.get_mut("message") else {
                    continue;
                };
                if let Some(tool_calls) =
                    message.get_mut("tool_calls").and_then(Value::as_array_mut)
                {
                    for tc in tool_calls.iter_mut() {
                        match self.redact_tool_call_function(
                            tc.get_mut("function"),
                            &mut redacted_argument_bytes,
                            redaction_memos,
                        ) {
                            RedactTransform::Changed => modified = true,
                            RedactTransform::AmplificationFailed => {
                                return RedactTransform::AmplificationFailed;
                            }
                            RedactTransform::Unchanged => {}
                        }
                    }
                }
                match self.redact_tool_call_function(
                    message.get_mut("function_call"),
                    &mut redacted_argument_bytes,
                    redaction_memos,
                ) {
                    RedactTransform::Changed => modified = true,
                    RedactTransform::AmplificationFailed => {
                        return RedactTransform::AmplificationFailed;
                    }
                    RedactTransform::Unchanged => {}
                }
            }
        }

        if let Some(output) = json.get_mut("output").and_then(Value::as_array_mut) {
            for item in output {
                let Some(input_key) = responses_call_input_key(item) else {
                    continue;
                };
                match self.redact_named_arguments(
                    Some(item),
                    input_key,
                    &mut redacted_argument_bytes,
                    redaction_memos,
                ) {
                    RedactTransform::Changed => modified = true,
                    RedactTransform::AmplificationFailed => {
                        return RedactTransform::AmplificationFailed;
                    }
                    RedactTransform::Unchanged => {}
                }
            }
        }

        // Same claim as `extract_anthropic_tool_calls`: envelope or a typed
        // `tool_use` block. Nested-only `content[].tool_use` without that claim
        // is not governed and must not be rewritten here.
        let anthropic_envelope = json.get("type").and_then(Value::as_str) == Some("message")
            || json.get("role").and_then(Value::as_str) == Some("assistant");
        let anthropic_holds_tool_use =
            json.get("content")
                .and_then(Value::as_array)
                .is_some_and(|blocks| {
                    blocks
                        .iter()
                        .any(|block| is_typed_tool_use(block, "tool_use"))
                });
        if (anthropic_envelope || anthropic_holds_tool_use)
            && let Some(content) = json.get_mut("content").and_then(Value::as_array_mut)
        {
            for block in content {
                match self.redact_named_arguments(
                    tool_use_block_call_mut(block, "tool_use"),
                    "input",
                    &mut redacted_argument_bytes,
                    redaction_memos,
                ) {
                    RedactTransform::Changed => modified = true,
                    RedactTransform::AmplificationFailed => {
                        return RedactTransform::AmplificationFailed;
                    }
                    RedactTransform::Unchanged => {}
                }
            }
        }

        if let Some(content) = json
            .get_mut("output")
            .filter(|output| output.is_object())
            .and_then(|output| output.get_mut("message"))
            .and_then(|message| message.get_mut("content"))
            .and_then(Value::as_array_mut)
        {
            for block in content {
                match self.redact_named_arguments(
                    tool_use_block_call_mut(block, "toolUse"),
                    "input",
                    &mut redacted_argument_bytes,
                    redaction_memos,
                ) {
                    RedactTransform::Changed => modified = true,
                    RedactTransform::AmplificationFailed => {
                        return RedactTransform::AmplificationFailed;
                    }
                    RedactTransform::Unchanged => {}
                }
            }
        }

        if let Some(candidates) = json.get_mut("candidates").and_then(Value::as_array_mut) {
            for part in candidates
                .iter_mut()
                .filter_map(|candidate| candidate.get_mut("content"))
                .filter_map(|content| content.get_mut("parts"))
                .filter_map(Value::as_array_mut)
                .flatten()
            {
                // Immutable probe first (same preference as `gemini_function_call`)
                // so the subsequent `&mut` borrow is unique.
                let camel = part.get("functionCall").is_some();
                let call = if camel {
                    part.get_mut("functionCall")
                } else {
                    part.get_mut("function_call")
                };
                let call = call.filter(|call| call.is_object());
                match self.redact_named_arguments(
                    call,
                    "args",
                    &mut redacted_argument_bytes,
                    redaction_memos,
                ) {
                    RedactTransform::Changed => modified = true,
                    RedactTransform::AmplificationFailed => {
                        return RedactTransform::AmplificationFailed;
                    }
                    RedactTransform::Unchanged => {}
                }
            }
        }

        if let Some(tool_calls) = json
            .get_mut("message")
            .and_then(|message| message.get_mut("tool_calls"))
            .and_then(Value::as_array_mut)
        {
            for tc in tool_calls {
                match self.redact_tool_call_function(
                    tc.get_mut("function"),
                    &mut redacted_argument_bytes,
                    redaction_memos,
                ) {
                    RedactTransform::Changed => modified = true,
                    RedactTransform::AmplificationFailed => {
                        return RedactTransform::AmplificationFailed;
                    }
                    RedactTransform::Unchanged => {}
                }
            }
        }
        if modified {
            RedactTransform::Changed
        } else {
            RedactTransform::Unchanged
        }
    }

    /// Redact one `function`/`function_call` object's `arguments` string in place.
    fn redact_tool_call_function(
        &self,
        function: Option<&mut Value>,
        redacted_argument_bytes: &mut usize,
        redaction_memos: Option<&HashMap<String, String>>,
    ) -> RedactTransform {
        self.redact_named_arguments(
            function,
            "arguments",
            redacted_argument_bytes,
            redaction_memos,
        )
    }

    /// Redact an extracted provider call while retaining the provider's native
    /// string-versus-object argument representation. A non-string replacement
    /// must parse as JSON of the same kind as the original value (an object
    /// stays an object); otherwise this fails closed.
    fn redact_named_arguments(
        &self,
        function: Option<&mut Value>,
        arguments_key: &str,
        redacted_argument_bytes: &mut usize,
        redaction_memos: Option<&HashMap<String, String>>,
    ) -> RedactTransform {
        let Some(function) = function else {
            return RedactTransform::Unchanged;
        };
        let Some(name) = function.get("name").and_then(Value::as_str) else {
            return RedactTransform::Unchanged;
        };
        let Some((_, policy)) = self.engine.policy_for(name) else {
            return RedactTransform::Unchanged;
        };
        if policy.action != ToolAction::RedactArgs || policy.blocked_arg_patterns.is_empty() {
            return RedactTransform::Unchanged;
        }
        let Some(args_value) = function.get(arguments_key) else {
            return RedactTransform::Unchanged;
        };
        // Capture kind before the `Cow` borrow so the later `&mut function`
        // assignment does not overlap the immutable probe.
        let args_is_string = args_value.is_string();
        let args_kind = std::mem::discriminant(args_value);
        let args = match args_value {
            Value::String(s) => Cow::Borrowed(s.as_str()),
            value => Cow::Owned(value.to_string()),
        };
        let memo_key = redaction_memo_key(name, &args);
        let (redacted, changed) =
            if let Some(redacted) = redaction_memos.and_then(|memos| memos.get(&memo_key)) {
                // Preflight already enforced per-call and aggregate bounds.
                (redacted.clone(), true)
            } else {
                let Ok(result) = redact_arguments(
                    &args,
                    &policy.blocked_arg_patterns,
                    &self.engine.response.redaction_placeholder,
                ) else {
                    return RedactTransform::AmplificationFailed;
                };
                result
            };
        if changed {
            let Some(next_total) = redacted_argument_bytes.checked_add(redacted.len()) else {
                return RedactTransform::AmplificationFailed;
            };
            if next_total > MAX_PARSE_BYTES {
                return RedactTransform::AmplificationFailed;
            }
            *redacted_argument_bytes = next_total;
            let replacement = if args_is_string {
                Value::String(redacted)
            } else {
                let Ok(parsed) = serde_json::from_str(&redacted) else {
                    return RedactTransform::AmplificationFailed;
                };
                if std::mem::discriminant(&parsed) != args_kind {
                    return RedactTransform::AmplificationFailed;
                }
                parsed
            };
            function[arguments_key] = replacement;
            RedactTransform::Changed
        } else {
            RedactTransform::Unchanged
        }
    }

    /// Govern the tool calls in a FINAL (post-transform) response body. Redaction
    /// is not available here — the redaction transform already ran — so a
    /// `redact_args` match fails closed (`redaction_unavailable = true`).
    async fn govern_final_response(&self, ctx: &mut RequestContext, json: &Value) -> PluginResult {
        if let Some(frames) = document_stream_frames(json) {
            let extracted = extract_record_tool_calls(frames);
            return self.govern_stream_extract(ctx, None, extracted).await;
        }
        let extract = extract_response_tool_calls(json);
        // Parity with the streaming finalizer and the buffered-SSE path: an
        // entry the extractor cannot policy-check (a missing or non-string
        // name), or an AI completion whose provider tool-call shape is not
        // recognized at all, fails closed in enforce mode and forwards in
        // dry-run.
        if let Some(result) = self.screen_response_extract(ctx, json, &extract) {
            return result;
        }
        let calls = extract.calls;
        if calls.is_empty() {
            return PluginResult::Continue;
        }
        let provider = self.resolve_response_provider(ctx, json);
        let model = json
            .get("model")
            .and_then(Value::as_str)
            .map(str::to_string);
        let corr = self.correlation(ctx, model, provider.as_deref());
        // Skip calls this plugin already governed/redacted, consuming the
        // recorded identities as a MULTISET: each recorded identity admits at
        // most its recorded count of identical calls, so a transform that
        // DUPLICATES an approved call has the copy re-evaluated (with
        // `cache_ttl_seconds: 0`, re-approved) instead of two executions riding
        // one approval. Approval-capable identities include the correlation
        // fields (consumer/proxy/model/provider — the approval cache key
        // fields), so a top-level `model` rewrite forces re-approval. A
        // deterministic `redact_args` identity deliberately omits those fields:
        // a model/provider-only rewrite cannot make this plugin's own safe
        // `[REDACTED_TOOL_ARG:<name>]` form look new and re-match the placeholder
        // as a blocked pattern.
        let context = correlation_digest(&corr);
        let identities: Vec<String> = calls
            .iter()
            .map(|call| self.governed_call_identity_hash(&context, call))
            .collect();
        let mut remaining = governed_call_counts(ctx, self.instance_id);
        let mut to_govern: Vec<ToolCall> = Vec::new();
        for (call, identity) in calls.into_iter().zip(identities.iter()) {
            match remaining.get_mut(identity) {
                Some(count) if *count > 0 => *count -= 1,
                _ => to_govern.push(call),
            }
        }
        if !to_govern.is_empty() {
            let batch = self
                .engine
                .govern_calls(&corr, &to_govern, &ctx.plugin_http_call_ns, true)
                .await;
            self.write_metadata(ctx, &batch);
            if batch.enforce_blocks {
                debug!(
                    target: "ai_tool_governor",
                    decision = batch.overall_label,
                    "rejecting response after transforms: {}",
                    batch.deny_reason.as_deref().unwrap_or("blocked")
                );
                return self.reject(&batch);
            }
        }
        // Re-record the full identity multiset (skipped + freshly cleared) so
        // a later re-check of this same call set — this path also runs from
        // `on_response_body` for a decoded mislabeled-JSON body — skips
        // one-for-one instead of re-firing approval webhooks.
        record_governed_identities(ctx, self.instance_id, &identities);
        PluginResult::Continue
    }

    /// Govern a fully-buffered `text/event-stream` response body. Reached when
    /// the stream inspector did not attach — streaming inspection is disabled
    /// (this plugin then keeps SSE labels buffered), or another buffering
    /// plugin / content-type-rewrite guard kept the SSE response on the
    /// buffered path — so its accumulated tool calls are governed rather than
    /// forwarded uninspected. Callers must pass DECODED bytes when the
    /// response carried a `Content-Encoding` (the recorded hash must match the
    /// decoded-hash comparison in the final re-check). Redaction is impossible
    /// on a buffered SSE body, so a `redact_args` match fails closed
    /// (`redaction_unavailable = true`).
    async fn govern_buffered_sse(&self, ctx: &mut RequestContext, body: &[u8]) -> PluginResult {
        if !self.inspect.any_buffered_response() || body.is_empty() {
            return PluginResult::Continue;
        }
        if body.len() > MAX_PARSE_BYTES {
            return self.uninspectable_governed_response(
                ctx,
                "streamed response body exceeds the inspectable size limit",
            );
        }
        // Opaque parity with the live inspector: SSE-labeled bytes that are
        // not valid UTF-8 (opaque/binary — e.g. compressed bytes whose
        // `Content-Encoding` header a transform stripped) cannot be parsed
        // for SSE frames at all. Extraction would find zero calls and
        // `calls.is_empty()` would forward a denied delta hiding inside even
        // under `default_action: deny`, so surface it as ungovernable
        // instead: fail closed in enforce, forward in dry-run.
        if std::str::from_utf8(body).is_err() {
            return self.uninspectable_governed_response(
                ctx,
                "streamed response body is not valid UTF-8 and cannot be inspected",
            );
        }
        let extracted = extract_sse_tool_calls(body);
        self.govern_stream_extract(ctx, Some(body), extracted).await
    }

    /// Govern a JSON-labeled or JSON-shaped body that is not ONE document:
    /// newline-delimited JSON (Ollama, Cohere v1) and any other sequence of
    /// JSON documents. Each record is governed like a stream frame, with the
    /// same outcomes as buffered SSE. `decoded` says the bytes came out of a
    /// `Content-Encoding`.
    ///
    /// Malformed bytes that hold no JSON record at all yield no governable call
    /// anywhere and keep the long-standing forward semantics. A record stream
    /// that cannot be read to its end does not: the client may act on the rest.
    async fn govern_json_records(
        &self,
        ctx: &mut RequestContext,
        content_type: &str,
        body: &[u8],
        decoded: bool,
    ) -> PluginResult {
        const UNDECODED: &str = "response body could not be inspected after decoding";
        if body.len() > MAX_PARSE_BYTES {
            return self.uninspectable_governed_response(ctx, UNDECODED);
        }
        // A complete, well-formed document `serde_json` merely cannot
        // materialize (nesting past its recursion limit) is read by other
        // parsers, so a tool call inside it was never evaluated.
        if is_well_formed_json(body) {
            return self.uninspectable_governed_response(ctx, UNMATERIALIZABLE_RESPONSE_JSON);
        }
        let Some(parsed) = parse_json_records(body, is_json_records_media_type(content_type))
        else {
            return if decoded {
                self.uninspectable_governed_response(ctx, UNDECODED)
            } else {
                PluginResult::Continue
            };
        };
        if parsed.ambiguous {
            return self.uninspectable_governed_response(ctx, AMBIGUOUS_RESPONSE_JSON);
        }
        if !parsed.complete {
            return self.uninspectable_governed_response(ctx, UNREADABLE_RESPONSE_RECORDS);
        }
        let extracted = extract_record_tool_calls(&parsed.records);
        self.govern_stream_extract(ctx, Some(body), extracted).await
    }

    /// Govern the tool calls extracted from a fully-buffered stream, whatever
    /// its framing (SSE, JSON records, a JSON array of frames). `inspected` is
    /// the representation whose hash lets the final re-check skip an unchanged
    /// body; `None` when the caller is that re-check.
    async fn govern_stream_extract(
        &self,
        ctx: &mut RequestContext,
        inspected: Option<&[u8]>,
        extracted: BufferedSseExtract,
    ) -> PluginResult {
        // Mirror the live streaming finalizer: a buffered SSE tool call that
        // cannot be policy-checked (missing `function.name` or non-string
        // `function.arguments`) is ungovernable. Fail closed in enforce, forward
        // in dry-run.
        //
        // Screen BEFORE staging the skip hash (same ordering as the decoded
        // JSON ambiguity screens): an ungovernable body was never governed, so
        // recording its hash would let dry-run Continue — or a later final
        // re-check after an enforce Reject — hash-skip bytes that must be
        // re-evaluated as uninspectable.
        if extracted.ungovernable {
            let reason = if extracted.ambiguous {
                AMBIGUOUS_RESPONSE_JSON
            } else {
                "streamed response body contains an ungovernable tool call"
            };
            return self.uninspectable_governed_response(ctx, reason);
        }
        // A frame carried a live tool-call marker no provider accumulator
        // claimed: the shape was present but unreadable, so this body was
        // never proven call-free. Record in BOTH postures (never silent), then
        // fail closed under the default `unknown_shape_action: deny` or
        // forward under the documented opt-out. Screened BEFORE the skip hash
        // for the same reason the ungovernable screen is.
        if extracted.unreadable_shape {
            Self::write_unrecognized_shape_observation_into(&self.engine, &mut ctx.metadata);
            if self.engine.unknown_shape_action == UnknownShapeAction::Deny {
                return self.uninspectable_governed_response(ctx, UNRECOGNIZED_RESPONSE_SHAPE);
            }
        }
        // Record the hash of the body governed here so the post-transform
        // `on_final_response_body` re-check (which routes the same bodies back
        // through this path) can skip an unchanged body instead of
        // re-governing it — for `require_approval` policies that would mean a
        // duplicate approval webhook call. Stored on the non-serialized
        // per-instance `ai_tool_governor_response_hashes` map so this body-derived hash never
        // reaches transaction logs. Staged only after the ungovernable screen
        // so governable responses (including empty-call bodies) keep
        // no-duplicate-approval skip behavior.
        if let Some(body) = inspected {
            self.set_response_hash(ctx, sha256_hex_bytes(body));
        }
        if extracted.calls.is_empty() {
            return PluginResult::Continue;
        }
        // Correlation precedence mirrors the live inspector: the model a
        // routing plugin / the request body recorded first, then the
        // model/provider the SSE frames themselves report — so approval
        // webhook and cache keys carry the served model/provider even when
        // request metadata is absent, and a decision made for one
        // model/provider is never reused for another.
        let provider = federation_provider(ctx).or(extracted.provider);
        let model = ctx
            .metadata
            .get(STREAM_MODEL_KEY)
            .or_else(|| ctx.metadata.get("ai_model"))
            .cloned()
            .or(extracted.model);
        let corr = self.correlation(ctx, model, provider.as_deref());
        // Skip calls a previous pass already governed, consuming the recorded
        // identities as a MULTISET (same semantics as the buffered-JSON final
        // re-check): a later benign transform — an appended keepalive comment,
        // a relabel, a reserialization — changes the body hash but not the
        // call identities, so an unchanged approved call is not re-sent to the
        // approval webhook (which a one-shot approval service or
        // `cache_ttl_seconds: 0` would deny).
        let context = correlation_digest(&corr);
        let identities: Vec<String> = extracted
            .calls
            .iter()
            .map(|call| self.governed_call_identity_hash(&context, call))
            .collect();
        let mut remaining = governed_call_counts(ctx, self.instance_id);
        let mut to_govern: Vec<ToolCall> = Vec::new();
        for (call, identity) in extracted.calls.into_iter().zip(identities.iter()) {
            match remaining.get_mut(identity) {
                Some(count) if *count > 0 => *count -= 1,
                _ => to_govern.push(call),
            }
        }
        if !to_govern.is_empty() {
            let batch = self
                .engine
                .govern_calls(&corr, &to_govern, &ctx.plugin_http_call_ns, true)
                .await;
            self.write_metadata(ctx, &batch);
            if batch.enforce_blocks {
                return self.reject(&batch);
            }
        }
        // Record the full identity multiset (skipped + freshly cleared) so the
        // final re-check skips unchanged calls one-for-one while a transform
        // that injects, duplicates, or rewrites a call is still re-evaluated.
        record_governed_identities(ctx, self.instance_id, &identities);
        PluginResult::Continue
    }

    /// A governed response body that cannot be inspected (an unsupported or
    /// undecodable content-encoding, an ungovernable call, or an oversized
    /// body): fail closed in enforce mode, forward in dry-run. Duplicate-key
    /// ambiguity additionally records a sanitized dry-run observation so
    /// rollout logs positively witness the finding without claiming deny.
    fn uninspectable_governed_response(
        &self,
        ctx: &mut RequestContext,
        reason: &'static str,
    ) -> PluginResult {
        if self.engine.mode == Mode::Enforce {
            return self.reject_uninspectable(ctx, "response body", reason);
        }
        if Self::is_ambiguity_reason(reason) {
            Self::write_ambiguity_observation_into(&self.engine, &mut ctx.metadata);
        }
        PluginResult::Continue
    }

    /// Why a buffered 2xx body that is neither SSE- nor JSON-shaped is
    /// uninspectable under streaming governance, or `None` when it is out of
    /// scope and may be forwarded.
    ///
    /// Only `streaming_response_tool_calls` governs streamed responses, and the
    /// live inspector (`response_stream_inspector`) cuts opaque bytes in
    /// enforce mode. The header-time refinement keeps every non-SSE label
    /// buffered, so that inspector never attaches to a Bedrock event stream or
    /// to opaque bytes under another label. The buffered path applies the same
    /// posture here:
    /// - an `application/vnd.amazon.eventstream` body is Bedrock's binary
    ///   streaming framing, which carries `toolUse` events this plugin cannot
    ///   parse. The label decides, and so do the bytes: a body that opens with
    ///   a valid event-stream prelude is the same framing under any (or no)
    ///   label. Either applies whether or not the request was marked as
    ///   streaming: an AWS SDK `ConverseStream` call carries no marker.
    /// - on a stream-marked request, binary bytes (invalid UTF-8 or C0 control
    ///   bytes, see `is_binary_body`) are the inspector's opaque case.
    ///
    /// A body with a `Content-Encoding` is judged after decoding, by
    /// `uninspectable_decoded_body_reason`, at the points that already decode
    /// it: the buffered hook's SSE and JSON decode paths, and the final
    /// re-check, which decodes every encoded body under this config before its
    /// hash skip. No extra decode is added for it.
    fn uninspectable_streamed_body_reason(
        &self,
        ctx: &RequestContext,
        content_type: &str,
        content_coded: bool,
        body: &[u8],
    ) -> Option<&'static str> {
        if !self.inspect.streaming_response_tool_calls || body.is_empty() {
            return None;
        }
        const EVENT_STREAM: &str = "binary event-stream response body cannot be inspected";
        const OPAQUE: &str = "opaque response body on a streaming request cannot be inspected";
        if is_aws_event_stream_content_type(content_type)
            || opens_with_aws_event_stream_prelude(body)
        {
            return Some(EVENT_STREAM);
        }
        if content_coded {
            return None;
        }
        (request_is_streaming(ctx) && is_binary_body(body)).then_some(OPAQUE)
    }

    /// The same posture for the DECODED bytes of a body that carried a
    /// `Content-Encoding`: event-stream framing on any request, binary bytes on
    /// a stream-marked one.
    fn uninspectable_decoded_body_reason(
        &self,
        ctx: &RequestContext,
        decoded: &[u8],
    ) -> Option<&'static str> {
        if !self.inspect.streaming_response_tool_calls || decoded.is_empty() {
            return None;
        }
        if opens_with_aws_event_stream_prelude(decoded) {
            return Some("binary event-stream response body cannot be inspected");
        }
        (request_is_streaming(ctx) && is_binary_body(decoded))
            .then_some("opaque response body on a streaming request cannot be inspected")
    }
}

#[async_trait]
impl Plugin for AiToolGovernor {
    fn name(&self) -> &str {
        "ai_tool_governor"
    }

    fn is_authorize_plugin(&self) -> bool {
        false
    }

    fn priority(&self) -> u16 {
        super::priority::AI_TOOL_GOVERNOR
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        crate::plugins::PluginHooks::BEFORE_PROXY
            | crate::plugins::PluginHooks::ON_RESPONSE_STREAM_TERMINATED
    }

    fn supported_protocols(&self) -> &'static [super::ProxyProtocol] {
        super::HTTP_ONLY_PROTOCOLS
    }

    fn gates_request_admission(&self) -> bool {
        true
    }

    fn enforces_finalized_request_policy(&self) -> bool {
        true
    }

    fn warmup_hostnames(&self) -> Vec<String> {
        self.engine
            .approval
            .as_ref()
            .map(|a| vec![a.hostname.clone()])
            .unwrap_or_default()
    }

    // --- Request path -----------------------------------------------------

    fn requires_request_body_before_before_proxy(&self) -> bool {
        // Streaming inspection also needs the request body in `before_proxy`
        // to detect `"stream": true` and set the stream marker that routes the
        // response as SSE (see `STREAM_REQUESTED_KEY`).
        self.enabled && (self.inspect.any_request() || self.inspect.streaming_response_tool_calls)
    }

    /// Every `POST` is buffered whatever its `Content-Type` says, because the
    /// label does not decide whether a body is governed (see
    /// `declares_governed_json`). Only a native gRPC label, whose body is
    /// length-prefixed frames, stays on the streaming path.
    fn should_buffer_request_body(&self, ctx: &RequestContext) -> bool {
        self.enabled
            && (self.inspect.any_request() || self.inspect.streaming_response_tool_calls)
            && ctx.method.eq_ignore_ascii_case("POST")
            && !json_sniff::is_native_grpc_label(
                ctx.headers.get("content-type").map(String::as_str),
            )
    }

    async fn before_proxy(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        if !self.enabled {
            return PluginResult::Continue;
        }
        let governs_request = self.inspect.any_request();
        let detects_streaming = self.inspect.streaming_response_tool_calls;
        if !governs_request && !detects_streaming {
            return PluginResult::Continue;
        }
        // Mirror `should_buffer_request_body`.
        let content_type = header_value(headers, "content-type");
        if !ctx.method.eq_ignore_ascii_case("POST")
            || json_sniff::is_native_grpc_label(content_type)
        {
            return PluginResult::Continue;
        }

        // A body whose label does not declare JSON enters governance only when
        // it may be a JSON document. The proxy publishes no text view of bytes
        // that are not UTF-8 (UTF-16 JSON, or a content-coded body); the final
        // hook sees those bytes, or the plaintext the representation gate
        // decodes for an enforcing instance, and decides there.
        if !self.declares_governed_json(content_type)
            && !ctx.metadata.get("request_body").is_some_and(|body| {
                json_sniff::sniffed_body_may_be_json(content_type, body.as_bytes())
            })
        {
            return PluginResult::Continue;
        }

        // Bodies this plugin is configured to govern but cannot inspect fail
        // CLOSED in enforce mode. Request decompression runs in later
        // body-transform hooks, so a `Content-Encoding`d body here is opaque; an
        // oversized or unparseable body is equally opaque. In dry-run (or a
        // streaming-only config) the request is forwarded, but conservatively
        // marked for the inspectable dispatch path since a `"stream": true`
        // flag inside it cannot be ruled out.
        let enforce_request = governs_request && self.engine.mode == Mode::Enforce;
        let mut uninspectable: Option<&'static str> = None;

        let body_size: usize = ctx
            .metadata
            .get("request_body_size_bytes")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);

        // Duplicate-object-member screen of the pre-transform request body,
        // computed before the `ctx.metadata` borrow below so it can use the
        // shared per-request memo (`body_validator` inspects this same body in
        // this same phase). The memo is moved out and straight back; it is keyed
        // on body digests, so moving it preserves every verdict. Bodies past the
        // inspection window are skipped here — they are already uninspectable
        // for size and must not pay for a scan.
        let mut json_scan_memo = std::mem::take(&mut ctx.json_scan_memo);
        let body_ambiguity = ctx
            .metadata
            .get("request_body")
            .filter(|body| body.len() <= MAX_PARSE_BYTES)
            .and_then(|body| json_scan_memo.ambiguity_str(body));
        ctx.json_scan_memo = json_scan_memo;

        let body = ctx.metadata.get("request_body");

        if header_value(headers, "content-encoding")
            .map(str::trim)
            .is_some_and(|enc| !enc.is_empty() && !enc.eq_ignore_ascii_case("identity"))
        {
            uninspectable = Some("request body has a content-encoding that cannot be inspected");
        }

        if uninspectable.is_none() {
            if body_size == 0 && body.is_none_or(|b| b.is_empty()) {
                // Empty body: nothing to govern.
                return PluginResult::Continue;
            }
            if body_size > MAX_PARSE_BYTES || body.is_some_and(|b| b.len() > MAX_PARSE_BYTES) {
                uninspectable = Some("request body exceeds the inspectable size limit");
            } else if json_sniff::declares_unreadable_charset(content_type) {
                uninspectable = Some(UNREADABLE_REQUEST_CHARSET);
            }
        }

        // Duplicate object member names make the governed document and the
        // dispatched bytes disagree: `serde_json` keeps the LAST tool name or
        // argument while a first-key-wins backend executes the first. This
        // plugin has no request-body transform, so it cannot canonicalize —
        // the body joins the uninspectable class and fails closed in enforce
        // mode (advisory `GHSA-c78j-5w9p-cpq6`).
        if uninspectable.is_none() && body_ambiguity.is_some() {
            uninspectable = Some(AMBIGUOUS_REQUEST_JSON);
        }

        let mut json = match uninspectable {
            Some(_) => None,
            // `request_body` metadata is absent for a non-UTF-8 (binary) body:
            // JSON must be UTF-8, so that is uninspectable too.
            None => body.and_then(|b| serde_json::from_str::<Value>(b).ok()),
        };
        // A name in another letter case, or a replaced member, makes the body as
        // ambiguous as a duplicate one does.
        if let Some(reason) = json.as_ref().and_then(|json| self.request_ambiguity(json)) {
            uninspectable = Some(reason);
            json = None;
        }
        let Some(json) = json else {
            let reason = uninspectable
                .unwrap_or("request body may be JSON but is not one parseable JSON document");
            if enforce_request {
                return self.reject_uninspectable(ctx, "request body", reason);
            }
            if Self::is_ambiguity_reason(reason) {
                Self::write_ambiguity_observation_into(&self.engine, &mut ctx.metadata);
            }
            if detects_streaming {
                ctx.metadata
                    .insert(STREAM_REQUESTED_KEY.to_string(), "true".to_string());
            }
            return PluginResult::Continue;
        };

        if detects_streaming && json.get("stream").and_then(Value::as_bool) == Some(true) {
            ctx.metadata
                .insert(STREAM_REQUESTED_KEY.to_string(), "true".to_string());
            if let Some(model) = request_model(&json) {
                ctx.metadata.insert(STREAM_MODEL_KEY.to_string(), model);
            }
        }
        if governs_request {
            // Record the hash of the exact body governed here so the
            // post-transform `on_final_request_body` re-check can skip an
            // unchanged backend-visible body instead of governing (and, for
            // `require_approval` policies, calling the webhook) a second time.
            // Stored on a non-serialized field so this arg-derived hash never
            // reaches transaction logs.
            if let Some(hash) = ctx.metadata.get("request_body").map(|b| sha256_hex(b)) {
                self.set_request_hash(ctx, hash);
            }
            return self.govern_request(ctx, &json).await;
        }
        PluginResult::Continue
    }

    // --- Final backend-visible request body (post-transform re-check) ------

    fn requires_request_body_buffering(&self) -> bool {
        // `requires_request_body_before_before_proxy` (used for streaming
        // detection) is gated by this flag in the proxy, so it must also be true
        // when only streaming inspection is enabled — otherwise a `stream: true`
        // JSON POST without an `Accept: text/event-stream` header is never
        // buffered and `before_proxy` cannot set the stream marker the response
        // routing reads (`STREAM_REQUESTED_KEY`).
        self.enabled && (self.inspect.any_request() || self.inspect.streaming_response_tool_calls)
    }

    /// Claim every `POST` an enforcing instance governs, so the shared request
    /// representation gate decodes a content coding before the hook below
    /// reads the body, or refuses the request when it cannot. Whether a coded
    /// body is a tool call can only be told from its plaintext, so the
    /// `Content-Type` does not decide the claim. Dry-run and streaming-only
    /// configurations refuse nothing and never claim.
    fn enforces_final_request_body_policy(
        &self,
        ctx: &RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> bool {
        self.enabled
            && self.inspect.any_request()
            && self.engine.mode == Mode::Enforce
            && !body.is_empty()
            && ctx.method.eq_ignore_ascii_case("POST")
            && !json_sniff::is_native_grpc_label(header_value(headers, "content-type"))
    }

    fn needs_final_request_body_context(&self) -> bool {
        // `govern_request` needs the real request context (consumer/proxy
        // correlation, `plugin_http_call_ns` for approval webhooks, metadata
        // writes), and streaming-only configs need it too so the final-body
        // `stream: true` re-detection can set the stream marker back on the
        // live request.
        self.enabled && (self.inspect.any_request() || self.inspect.streaming_response_tool_calls)
    }

    /// Re-run the deterministic request policy on the FINAL backend-visible body.
    ///
    /// `before_proxy` governs the body as first buffered, but `request_transformer`
    /// (3000) and other `transform_request_body` hooks run afterward and can add
    /// or rewrite JSON fields — turning an allowed body into a denied `tools/call`
    /// or a disallowed `tools[]` definition before it reaches the backend. This
    /// hook closes that gap. Request decompression also runs in `transform_request_body`,
    /// so a body opaque to `before_proxy` may be plaintext here. A trusted
    /// `mcp_gateway` aggregate-router name rewrite is remapped back to the public
    /// policy identity only when the final wire name exactly matches the staged
    /// upstream alias; arguments and unrelated name changes are still governed.
    async fn on_final_request_body_with_context(
        &self,
        ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        let governs_request = self.enabled && self.inspect.any_request();
        let detects_streaming = self.enabled && self.inspect.streaming_response_tool_calls;
        if !governs_request && !detects_streaming {
            return PluginResult::Continue;
        }
        if !ctx.method.eq_ignore_ascii_case("POST") {
            return PluginResult::Continue;
        }
        // Read the plaintext the representation gate staged when the body
        // carries a content coding this instance (or a sibling) claimed.
        let decoded_view = ctx.inspectable_final_request_body_owned();
        let still_encoded = decoded_view.is_none() && has_non_identity_content_encoding(headers);
        let body: &[u8] = decoded_view.as_deref().unwrap_or(body);
        // An empty body has nothing to detect or govern (it is not
        // "uninspectable" in the fail-closed sense).
        if body.is_empty() {
            return PluginResult::Continue;
        }
        // Decide scope as `before_proxy` does, from the FINAL label and bytes:
        // a `request_transformer` can strip or relabel `Content-Type` while still
        // applying JSON body rules. A framed gRPC/gRPC-Web `+json` label is NOT a
        // JSON label (the body is length-prefixed wire frames): genuine frames
        // are left alone, while a transform that merely relabeled a
        // still-JSON-shaped body is caught by the sniff.
        let content_type = header_value(headers, "content-type");
        let json_ct = self.declares_governed_json(content_type);
        let is_opaque_native_grpc = json_sniff::is_native_grpc_label(content_type)
            && super::grpc_web::bytes_are_complete_grpc_frames(
                body,
                super::grpc_web::GrpcFramingRepresentation::Native,
            )
            && body
                .get(..json_sniff::NATIVE_GRPC_FRAME_HEADER_LEN)
                .map(|header| {
                    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
                    json_sniff::NATIVE_GRPC_FRAME_HEADER_LEN.saturating_add(len as usize)
                })
                .and_then(|end| {
                    (end <= json_sniff::NATIVE_GRPC_FIRST_FRAME_INSPECT_CAP)
                        .then(|| body.get(..end))
                        .flatten()
                })
                .and_then(json_sniff::strict_framed_prefix_is_json_document)
                .is_none();
        let json_shaped =
            !is_opaque_native_grpc && json_sniff::sniffed_body_may_be_json(content_type, body);
        if !json_ct && !json_shaped {
            return PluginResult::Continue;
        }

        // Under a declared charset other than UTF-8 the bytes read here may be
        // another document to the backend, even when they are the exact bytes
        // `before_proxy` governed under a label a later rule rewrote.
        let unreadable_charset = json_sniff::declares_unreadable_charset(content_type);
        let inspectable = !still_encoded && !unreadable_charset && body.len() <= MAX_PARSE_BYTES;
        // Fast path: if `before_proxy` already parsed, stream-classified, and
        // governed these exact bytes, skip the duplicate duplicate-key scan and
        // `serde_json::Value` DOM parse completely.
        let precomputed_final_hash = if governs_request && inspectable {
            let hash = sha256_hex_bytes(body);
            if self.request_hash(ctx) == Some(hash.as_str()) {
                return PluginResult::Continue;
            }
            Some(hash)
        } else {
            None
        };
        // Screen the FINAL backend-visible bytes for duplicate object member
        // names, sharing the verdict with the other governed plugins running in
        // this stage. Ambiguity makes the body uninspectable: these are the
        // exact bytes the backend will parse, and this plugin cannot rewrite
        // them (advisory `GHSA-c78j-5w9p-cpq6`).
        let mut ambiguity = inspectable
            .then(|| ctx.json_scan_memo.ambiguity(body))
            .flatten()
            .map(|_| AMBIGUOUS_REQUEST_JSON);
        let mut json = (inspectable && ambiguity.is_none())
            .then(|| serde_json::from_slice::<Value>(body).ok())
            .flatten();
        if let Some(reason) = json.as_ref().and_then(|json| self.request_ambiguity(json)) {
            ambiguity = Some(reason);
            json = None;
        }

        // Re-detect the stream mode on the FINAL backend-visible body: a
        // `request_transformer` body rule may have added OR removed `stream:
        // true` after `before_proxy` ran. `forces_reqwest_dispatch` /
        // `request_is_streaming` (consulted after this hook) read the marker to
        // prefer the reqwest path (a scoped optimization; the inspector runs on
        // every dispatch arm) and — in a streaming-only config
        // (`response_tool_calls: false`) — to route the response as an SSE
        // fallback vs. ordinary buffered JSON. The backend-visible request
        // governs the response mode, so the marker must track it in BOTH
        // directions.
        if detects_streaming {
            let already_marked =
                ctx.metadata.get(STREAM_REQUESTED_KEY).map(String::as_str) == Some("true");
            // An uninspectable final body (encoded, oversized, in another
            // charset, non-JSON) cannot rule out `stream: true`, so treat it as
            // streaming — reqwest dispatch is always valid, and this preserves
            // the round-14 transformer-adds-stream fix.
            let is_stream = match &json {
                Some(json) => json.get("stream").and_then(Value::as_bool) == Some(true),
                None => true,
            };
            if is_stream && !already_marked {
                ctx.metadata
                    .insert(STREAM_REQUESTED_KEY.to_string(), "true".to_string());
            } else if !is_stream && json.is_some() {
                // A `request_transformer` rewrote an initially-streaming request
                // to `stream: false` (or removed the field): the backend now
                // sees a non-streaming request, so CLEAR the stale marker (and
                // the dependent stream model) or a normal non-streaming JSON
                // response would be mis-governed as an SSE fallback and denied
                // under a streaming-only config. Only clear when a final body
                // was actually parsed and is provably non-streaming — never on
                // an unparseable/absent body, which stays conservatively marked
                // (round-14).
                ctx.metadata.remove(STREAM_REQUESTED_KEY);
                ctx.metadata.remove(STREAM_MODEL_KEY);
            }
            // Refresh the recorded model from the FINAL backend-visible body —
            // a `request_transformer` can change `model` after the initial
            // detection, the stream inspector seeds its correlation from this
            // key (and ignores SSE-frame models once correlation is `Some`),
            // and approval webhooks/cache must key on the model the backend
            // actually serves. When an inspectable final body no longer
            // carries a model, drop the stale key so the inspector falls back
            // to the `model` reported in the SSE frames. Only runs on a parsed
            // STILL-streaming body; the non-streaming clear branch above
            // already removed both keys, and an uninspectable body leaves the
            // last-known value in place.
            if is_stream && json.is_some() {
                match json.as_ref().and_then(request_model) {
                    Some(model) => {
                        ctx.metadata.insert(STREAM_MODEL_KEY.to_string(), model);
                    }
                    None => {
                        ctx.metadata.remove(STREAM_MODEL_KEY);
                    }
                }
            }
        }

        if !governs_request {
            return PluginResult::Continue;
        }

        // Unchanged since `before_proxy` governed it: nothing new to check, and
        // re-governing would risk a duplicate approval webhook.
        let final_hash = precomputed_final_hash.unwrap_or_else(|| sha256_hex_bytes(body));
        if !unreadable_charset && self.request_hash(ctx) == Some(final_hash.as_str()) {
            return PluginResult::Continue;
        }

        // A final body that is still encoded, oversized, declared in another
        // charset or unparseable cannot be inspected: fail closed in enforce
        // mode so a transform (or a body `before_proxy` could not read) cannot
        // smuggle a denied call past policy.
        // Only fail closed for a request this plugin actually governs — a JSON
        // content type or one `before_proxy` already governed — so a non-JSON
        // request another plugin merely buffered is not rejected here.
        let Some(json) = json else {
            let was_governed = self.request_hash(ctx).is_some();
            if self.engine.mode == Mode::Enforce && (json_ct || json_shaped || was_governed) {
                return self.reject_uninspectable(
                    ctx,
                    "request body",
                    if let Some(reason) = ambiguity {
                        reason
                    } else if unreadable_charset {
                        UNREADABLE_REQUEST_CHARSET
                    } else {
                        "final request body cannot be inspected (encoded, oversized, or not JSON)"
                    },
                );
            }
            if ambiguity.is_some() {
                Self::write_ambiguity_observation_into(&self.engine, &mut ctx.metadata);
            }
            return PluginResult::Continue;
        };
        self.set_request_hash(ctx, final_hash);
        self.govern_request(ctx, &json).await
    }

    // --- Buffered response path -------------------------------------------

    fn requires_response_body_buffering(&self) -> bool {
        self.enabled && self.inspect.any_buffered_response()
    }

    /// Buffer by default whenever a response inspection surface is enabled.
    /// The pre-header decision cannot see response `Content-Type` or
    /// `Content-Encoding`: even an unmarked/bodyless request such as
    /// `GET /events` can return encoded SSE, which the raw live inspector cannot
    /// decode. The header-time refinement below releases only unencoded SSE to
    /// that inspector (plus framed gRPC, which is out of scope) and keeps
    /// encoded/ambiguous bodies on the decode-and-govern path.
    /// `should_buffer_response_body_for_content_type` downgrades ONLY an event
    /// stream that the live SSE inspector will actually govern
    /// (`streaming_response_tool_calls` enabled) and framed gRPC/gRPC-Web back
    /// to the streaming path.
    fn should_buffer_response_body(&self, _ctx: &RequestContext) -> bool {
        self.enabled && self.inspect.any_buffered_response()
    }

    fn should_buffer_response_body_for_content_type(
        &self,
        ctx: &RequestContext,
        content_type: Option<&str>,
        response_status: u16,
        response_headers: &HashMap<String, String>,
    ) -> bool {
        if !self.should_buffer_response_body(ctx) || !(200..300).contains(&response_status) {
            return false;
        }
        // Deliberate FailClosed posture: on a governed request, an ambiguously
        // labeled 2xx response stays BUFFERED so `on_response_body` (and its
        // `looks_like_json` fallback) can inspect it. The proxy's header-time
        // refinement downgrades plugin-forced buffering back to streaming when
        // every plugin declines the content type, so declining `text/html`,
        // `text/plain`, or a missing `Content-Type` here would let a mislabeled
        // Chat Completions JSON body containing a denied tool call stream to
        // the client uninspected. Framed gRPC/gRPC-Web (length-prefixed wire
        // frames owned by the gRPC machinery) is always released — out of this
        // plugin's scope. A `text/event-stream` label is released ONLY when
        // streaming inspection is enabled AND the response carries no
        // `Content-Encoding`, so a live SSE inspector will
        // actually attach and govern it; with streaming inspection disabled
        // there is no inspector, and releasing the label would let real SSE
        // tool-call deltas — or a Chat Completions JSON body a transform
        // relabeled `text/event-stream` — stream past governance entirely.
        // Kept buffered, buffered-SSE governance handles real SSE and the
        // JSON-shape fallback catches the mislabeled JSON.
        match content_type {
            Some(ct) => {
                if is_framed_grpc_content_type(ct) {
                    return false;
                }
                if is_event_stream_content_type(ct) {
                    // The live inspector reads the RAW byte stream, so an SSE
                    // label with a non-identity `Content-Encoding` must stay
                    // BUFFERED even when streaming inspection is enabled:
                    // compressed bytes parse as zero SSE events, and releasing
                    // them would forward denied tool-call deltas ungoverned.
                    // The buffered path decodes (`decompress_within_limit`)
                    // and governs the decoded frames, failing closed on an
                    // undecodable encoding in enforce mode.
                    if has_non_identity_content_encoding(response_headers) {
                        return true;
                    }
                    return !self.inspect.streaming_response_tool_calls;
                }
                true
            }
            None => true,
        }
    }

    async fn on_response_body(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &mut HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        // `any_buffered_response()` also covers a streaming-only config whose
        // backend returned a plain JSON body instead of SSE (the SSE fallback):
        // that body is delivered on the buffered path and must still be governed.
        if !self.enabled || !self.inspect.any_buffered_response() {
            return PluginResult::Continue;
        }
        if !(200..300).contains(&response_status) {
            return PluginResult::Continue;
        }
        let content_type = header_value(response_headers, "content-type").unwrap_or("");
        // Framed gRPC/gRPC-Web (including the `+json` variants) is
        // length-prefixed wire frames owned by the gRPC machinery, not a bare
        // JSON document — explicitly OUT OF SCOPE, mirroring the request-side
        // exclusion. This plugin never buffers those labels itself, but when
        // the response is buffered for reasons outside this plugin
        // (`response_body_mode: Buffer`, another buffering plugin) this hook
        // still runs and `is_json_content_type` matches `+json` suffixes, so
        // without this gate an oversized framed-gRPC body would be
        // fail-closed rejected despite never being governable here.
        if is_framed_grpc_content_type(content_type) {
            return PluginResult::Continue;
        }
        // A streamed response that streaming governance would have inspected
        // (Bedrock event-stream framing, or opaque bytes on a stream-marked
        // request) stays BUFFERED, so the live inspector's opaque cut never
        // runs: fail closed here instead of forwarding a denied tool call
        // ungoverned. Decided before every label/shape route below, because
        // the label does not change the bytes: binary framing under an SSE
        // label yields no SSE events, and under a JSON label it is not
        // parseable JSON, so either route would forward it.
        //
        // The coding is the one these bytes carry. The live header field can
        // name one that is not there: the gateway compression plugin commits it
        // in `after_proxy`, but transforms the body after this hook.
        let wire_encoding =
            super::response_representation::pre_transport_body_coding(ctx, response_headers)
                .and_then(non_identity_coding)
                .map(str::to_string);
        if let Some(reason) = self.uninspectable_streamed_body_reason(
            ctx,
            content_type,
            wire_encoding.is_some(),
            body,
        ) {
            return self.uninspectable_governed_response(ctx, reason);
        }
        // A buffered `text/event-stream` body means the stream inspector never
        // attached (streaming inspection disabled, or another plugin/guard
        // kept it buffered): govern the SSE tool calls here rather than
        // forwarding them uninspected. Routing is by SHAPE first, label
        // second — the label is not trustworthy: an upstream can omit
        // `text/event-stream`, and a `response_transformer` header rule can
        // relabel it (e.g. `text/plain`) while leaving the SSE frames intact.
        // An SSE-SHAPED body (see `looks_like_sse`) is routed through
        // buffered-SSE governance regardless of the header — even an
        // `application/json` relabel: an SSE-shaped body can never parse as
        // JSON, so the JSON path below could only forward it uninspected.
        if looks_like_sse(body) {
            return self.govern_buffered_sse(ctx, body).await;
        }
        if is_event_stream_content_type(content_type) {
            // SSE-labeled but not SSE-shaped plaintext. Try the plaintext
            // JSON-shape route first. A real upstream-encoded body will not
            // look like JSON and continues to the bounded decode path below.
            if !looks_like_json(body)
                && let Some(encoding) = wire_encoding.as_deref()
            {
                // An SSE label with a `Content-Encoding`: DECODE FIRST (the
                // same gzip/br/zstd decode the final re-check uses) and govern the
                // decoded bytes. Feeding compressed bytes into the SSE
                // extractor would find zero calls and record the COMPRESSED
                // hash, letting the final re-check hash-skip denied deltas.
                // An undecodable/unsupported encoding or decoded output past
                // the cap fails closed in enforce mode, forwards in dry-run
                // (round-8 undecodable semantics).
                let Some(decoded) = decompress_within_limit(encoding, body) else {
                    return self.uninspectable_governed_response(
                        ctx,
                        "response body has a content-encoding that cannot be inspected",
                    );
                };
                if let Some(reason) = self.uninspectable_decoded_body_reason(ctx, &decoded) {
                    return self.uninspectable_governed_response(ctx, reason);
                }
                if looks_like_json(&decoded) {
                    // Mislabeled Chat Completions JSON under an SSE label,
                    // encoded: govern the decoded JSON. Redaction is
                    // impossible here (the redaction transform sees the
                    // still-encoded bytes), so this rides the
                    // redact-unavailable final-response path; the decoded hash
                    // is recorded so an unchanged final body is not
                    // re-governed.
                    if !self.governs_json_body(ctx, content_type, &decoded) {
                        return PluginResult::Continue;
                    }
                    // Same duplicate-member screen the other decoded JSON paths
                    // run, and BEFORE the skip hash is staged: an ambiguous body
                    // governed from the `serde_json` last-wins view while the
                    // client reads a first-wins view is uninspectable, and
                    // recording its hash first would let the terminal re-check
                    // hash-skip the very bytes that were never governable
                    // (advisory `GHSA-c78j-5w9p-cpq6`).
                    if ctx
                        .json_scan_memo
                        .ambiguity(strip_json_bom(&decoded))
                        .is_some()
                    {
                        return self.uninspectable_governed_response(ctx, AMBIGUOUS_RESPONSE_JSON);
                    }
                    let Some(json) = parse_json_within_limit(&decoded) else {
                        return self
                            .govern_json_records(ctx, content_type, &decoded, true)
                            .await;
                    };
                    self.set_response_hash(ctx, sha256_hex_bytes(&decoded));
                    return self.govern_final_response(ctx, &json).await;
                }
                return self.govern_buffered_sse(ctx, &decoded).await;
            }
            if !looks_like_json(body) {
                return self.govern_buffered_sse(ctx, body).await;
            }
            // SSE-labeled but JSON-SHAPED: mislabeled Chat Completions JSON —
            // fall through to the JSON path below (the round-8 content-type
            // refinement keeps this label buffered when no live inspector
            // attaches, precisely so this body cannot bypass governance).
        }
        // A `response_transformer` header rule runs in `after_proxy` before this
        // hook and can remove/relabel `Content-Type: application/json` while
        // leaving the Chat Completions JSON intact, so also inspect a JSON-shaped
        // body even when the header no longer says JSON.
        if !is_json_content_type(content_type)
            && !is_json_records_media_type(content_type)
            && !looks_like_json(body)
        {
            return PluginResult::Continue;
        }
        // A streaming-only config governs a buffered JSON body only for a
        // streaming request's SSE fallback or a body that is itself a stream of
        // JSON records, never an ordinary JSON response.
        if !self.governs_json_body(ctx, content_type, body) {
            return PluginResult::Continue;
        }
        if body.is_empty() {
            return PluginResult::Continue;
        }
        let wire_encoding = wire_encoding.as_deref();
        if body.len() > MAX_PARSE_BYTES && wire_encoding.is_none() {
            // A padded PLAINTEXT response must not smuggle governed tool
            // calls past the parse limit: fail closed in enforce mode. The
            // wire-size cap applies only to identity/plaintext bodies — for
            // a body with a `Content-Encoding` the real inspection bound is
            // the DECODED size (`decompress_within_limit`'s cap below): an
            // incompressible payload can exceed the cap on the wire while
            // its decoded JSON is comfortably inspectable, and rejecting it
            // before the decode attempt would 502 legitimate traffic.
            if self.engine.mode == Mode::Enforce {
                return self.reject_uninspectable(
                    ctx,
                    "response body",
                    "response body exceeds the inspectable size limit",
                );
            }
            return PluginResult::Continue;
        }
        // Duplicate-object-member screen of the raw backend body. A body whose
        // `choices[].message.tool_calls[]` this plugin would evaluate on a
        // last-wins collapse, while the client's parser reads a first-wins view
        // of the same bytes, is uninspectable — and these bytes are forwarded
        // unchanged, so ambiguity cannot be canonicalized away (advisory
        // `GHSA-c78j-5w9p-cpq6`). Screened on the BOM-stripped bytes the parse
        // below actually consumes.
        if body.len() <= MAX_PARSE_BYTES
            && ctx.json_scan_memo.ambiguity(strip_json_bom(body)).is_some()
        {
            return self.uninspectable_governed_response(ctx, AMBIGUOUS_RESPONSE_JSON);
        }
        // The plaintext parse is attempted only within the wire cap (the cap
        // bounds serde CPU); an encoded body past it goes straight to the
        // bounded decode branch. `parse_json_within_limit` strips a leading
        // UTF-8 BOM so a `\u{feff}`-prefixed Chat Completions body is governed
        // rather than forwarded as unparseable (the SSE path already strips it).
        let parsed = (body.len() <= MAX_PARSE_BYTES)
            .then(|| parse_json_within_limit(body))
            .flatten();
        let json = match parsed {
            Some(json) => json,
            None => {
                // A JSON-labeled body that does not parse as plaintext but
                // carries a `Content-Encoding` is usually a perfectly valid
                // compressed Chat Completions response (an upstream that
                // gzips its JSON): DECODE FIRST — the same gzip/br/zstd decode the
                // SSE branch above and the final re-check use — and govern
                // the DECODED bytes. Fail closed only when decoding actually
                // fails (unsupported/corrupt encoding, or output past the
                // cap); rejecting before the decode attempt would 502
                // legitimate compressed responses.
                let Some(encoding) = wire_encoding else {
                    // Unencoded and not one JSON document despite the JSON
                    // label/shape: a stream of JSON records, a document past
                    // the parser's limits, or malformed bytes.
                    return self
                        .govern_json_records(ctx, content_type, body, false)
                        .await;
                };
                let Some(decoded) = decompress_within_limit(encoding, body) else {
                    return self.uninspectable_governed_response(
                        ctx,
                        "response body has a content-encoding that cannot be inspected",
                    );
                };
                if let Some(reason) = self.uninspectable_decoded_body_reason(ctx, &decoded) {
                    return self.uninspectable_governed_response(ctx, reason);
                }
                // Decoded SSE frames under a JSON (or relabeled) header:
                // buffered-SSE governance on the decoded bytes, mirroring the
                // final re-check's decoded-shape routing (it records the
                // decoded hash itself).
                if looks_like_sse(&decoded) {
                    return self.govern_buffered_sse(ctx, &decoded).await;
                }
                // Same duplicate-member screen on the DECODED bytes: a
                // compressed governed body must not reach policy on a
                // last-wins collapse either. Screened BEFORE the hash is
                // staged, so an ambiguous body never gets a skip hash the
                // terminal re-check could honour.
                if ctx
                    .json_scan_memo
                    .ambiguity(strip_json_bom(&decoded))
                    .is_some()
                {
                    return self.uninspectable_governed_response(ctx, AMBIGUOUS_RESPONSE_JSON);
                }
                // Record the DECODED hash: the final re-check compares its
                // own decode against this, so a compression-only final body
                // is hash-skipped instead of re-governed (no duplicate
                // approval webhook).
                let Some(json) = parse_json_within_limit(&decoded) else {
                    return self
                        .govern_json_records(ctx, content_type, &decoded, true)
                        .await;
                };
                self.set_response_hash(ctx, sha256_hex_bytes(&decoded));
                // The in-place redaction transform sees the still-encoded
                // bytes and cannot rewrite them, so a decoded-governed
                // encoded body rides the redaction-unavailable final-response
                // path: a `redact_args` match fails closed (round-11
                // semantics) instead of forwarding the matched secret.
                return self.govern_final_response(ctx, &json).await;
            }
        };

        // One JSON array of stream frames (Gemini `streamGenerateContent`
        // without `alt=sse`), or the only event of a stream of JSON records, is a
        // stream, not a completion document.
        if let Some(frames) = document_stream_frames(&json) {
            let extracted = extract_record_tool_calls(frames);
            return self.govern_stream_extract(ctx, Some(body), extracted).await;
        }

        // Record the hash of the raw backend body governed here so the
        // post-transform `on_final_response_body` re-check can skip an unchanged
        // client-visible body (recorded even when there are no calls: a later
        // `response_transformer` that injects one changes the hash and forces a
        // fresh evaluation). Stored on the non-serialized
        // per-instance `ai_tool_governor_response_hashes` map, off `ctx.metadata`.
        self.set_response_hash(ctx, sha256_hex_bytes(body));

        let extract = extract_response_tool_calls(&json);
        // Streaming parity: an ungovernable tool-call entry (a missing or
        // non-string name) must not slide past policy because the extractor
        // dropped it — with all entries unnamed, `calls.is_empty()` would
        // Continue even under `default_action: deny`. The same holds for an AI
        // completion whose provider tool-call envelope this plugin cannot read
        // at all: it was never proven call-free. Fail closed in enforce mode,
        // forward (with a recorded observation) in dry-run.
        if let Some(result) = self.screen_response_extract(ctx, &json, &extract) {
            return result;
        }
        let calls = extract.calls;
        if calls.is_empty() {
            return PluginResult::Continue;
        }

        let provider = self.resolve_response_provider(ctx, &json);
        let model = json
            .get("model")
            .and_then(Value::as_str)
            .map(str::to_string);
        let corr = self.correlation(ctx, model, provider.as_deref());

        let batch = self
            .engine
            .govern_calls(
                &corr,
                &calls,
                &ctx.plugin_http_call_ns,
                // The redaction transform has the narrower `governs_buffered_json`
                // gate: it never rewrites a body governed only because it is
                // labelled as a stream of JSON records. A match in one has to be
                // refused, also when the stream holds a single record.
                !super::response_body_rewrite_allowed(response_status)
                    || !self.governs_buffered_json(ctx),
            )
            .await;
        self.write_metadata(ctx, &batch);

        if batch.enforce_blocks {
            debug!(
                target: "ai_tool_governor",
                decision = batch.overall_label,
                "rejecting response: {}",
                batch.deny_reason.as_deref().unwrap_or("blocked")
            );
            if let Some(state) = ctx.plugin_state_opt_mut() {
                state
                    .ai_tool_governor_redaction_memos
                    .remove(&self.instance_id);
            }
            return self.reject(&batch);
        }
        if ctx.finalized_response_replay
            && self.engine.mode == Mode::Enforce
            && batch
                .per_call
                .iter()
                .any(|decision| !decision.redact_patterns.is_empty())
        {
            ctx.plugin_state_mut()
                .ai_tool_governor_replay_redactions
                .insert(self.instance_id);
        }
        // Stage preflighted redaction rewrites for the transform hook. One
        // instance's aggregate value bytes are capped at MAX_PARSE_BYTES during
        // govern_calls, and the context retains at most ONE instance's memo set
        // at a time. Otherwise many configured governor instances could each
        // stage another inspectable window before any transform hook runs.
        // Instances that do not win this bounded slot safely recompute during
        // their transform instead of multiplying per-request memory.
        if let Some(state) = ctx.plugin_state_opt_mut() {
            state
                .ai_tool_governor_redaction_memos
                .remove(&self.instance_id);
        }
        if !batch.redaction_memos.is_empty()
            && ctx
                .plugin_state()
                .is_none_or(|state| state.ai_tool_governor_redaction_memos.is_empty())
        {
            ctx.plugin_state_mut()
                .ai_tool_governor_redaction_memos
                .insert(self.instance_id, batch.redaction_memos);
        }
        // Record the governed calls with multiset counts so the final re-check
        // skips them one-for-one. Approval-capable calls use correlation-aware
        // identities; deterministic `redact_args` calls use name/args only.
        // Redaction updates the latter record to the redacted args below.
        self.record_governed_calls(ctx, &corr, &calls);
        PluginResult::Continue
    }

    async fn transform_response_body_with_context(
        &self,
        ctx: &mut RequestContext,
        body: &[u8],
        content_type: Option<&str>,
        _response_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        // Context-aware so the redaction path is gated the same way as the
        // governance path: a streaming-only config redacts a JSON body only for
        // a streaming request's SSE fallback, not an ordinary JSON response.
        if !self.enabled
            || !self.needs_response_transform
            || self.engine.mode == Mode::DryRun
            || !self.governs_buffered_json(ctx)
        {
            return None;
        }
        // Framed gRPC/gRPC-Web is out of scope (same gate as the buffered
        // hooks): defense in depth — `on_response_body` no longer records the
        // governed-hash marker for those labels, so the marker gate below
        // already declines, but a rewrite of framed wire bytes must never be
        // possible even if that changes.
        if content_type.is_some_and(is_framed_grpc_content_type) {
            return None;
        }
        // Redaction rewrites only bodies this plugin actually governed in
        // `on_response_body` (the governed-response hash marker is recorded
        // only for 2xx in-scope bodies). Without the marker gate, a
        // content-type-only gate would silently rewrite out-of-scope bodies —
        // e.g. a backend 4xx/5xx JSON error whose shape happens to contain
        // `choices[].message.tool_calls[]`, which `on_response_body` skips as
        // non-2xx before recording the hash.
        self.response_hash(ctx)?;
        // Mirror the `looks_like_json` fallback in `on_response_body`: a header
        // rule can strip/relabel `Content-Type: application/json` before this
        // transform runs while leaving the governed JSON intact. Redaction must
        // still rewrite it — returning `None` here would forward the matched
        // argument unredacted, and the final re-check would skip the unchanged
        // governed hash.
        let json_ct = content_type.is_some_and(is_json_content_type);
        if !json_ct && !looks_like_json(body) {
            return None;
        }
        if body.is_empty() || body.len() > MAX_PARSE_BYTES {
            return None;
        }
        // Strip a leading BOM (same as the governance parse) so a BOM-prefixed
        // governed body — now inspected by `on_response_body` — is also
        // redactable rather than forwarded unredacted; the re-serialized output
        // is BOM-free valid JSON.
        //
        // Defence in depth: `on_response_body` already fails closed on an
        // ambiguous governed body, but a later transform could hand this hook
        // different bytes. Clearing the skip ledgers (rather than returning a
        // silent `None`, which would forward the body unredacted and let the
        // terminal re-check hash-skip it) routes the ambiguity to
        // `on_final_response_body`, which fails closed — the same recovery the
        // serialization-overflow branch below uses. Use the shared per-request
        // memo (exact BOM-stripped bytes as key) like every other
        // context-bearing screen on this plugin.
        if ctx.json_scan_memo.ambiguity(strip_json_bom(body)).is_some() {
            self.clear_response_hash(ctx);
            if let Some(state) = ctx.plugin_state_opt_mut() {
                state.ai_tool_governor_call_hashes.remove(&self.instance_id);
            }
            return None;
        }
        let mut json: Value = serde_json::from_slice(strip_json_bom(body)).ok()?;
        // Redaction's skip authorization is bound to the exact input
        // `on_response_body` governed. A transform that ran between the two
        // hooks (for example a `response_transformer` under a priority
        // override) may have rewritten or injected calls this plugin never
        // evaluated, so those must not inherit the governed state.
        let input_unchanged = self.response_hash(ctx) == Some(sha256_hex_bytes(body).as_str());
        let pre_redaction_calls = extract_response_tool_calls(&json).calls;
        // The redacted document is serialized through a sink bounded by this
        // response's retained ceiling as well as the inspectable limit, so an
        // escaping-amplified rewrite is refused while it is written
        // (GHSA-pwcm-6rh8-f2gh).
        let retained_ceiling = ctx.retained_response_body_ceiling();
        // Consume the preflight memo with the rewrite attempt so hostile
        // redacted arguments are not retained after the transform installs
        // them (or after AmplificationFailed clears skip state).
        let redaction_memos = ctx.plugin_state_opt_mut().and_then(|state| {
            state
                .ai_tool_governor_redaction_memos
                .remove(&self.instance_id)
        });
        match self.redact_response(&mut json, redaction_memos.as_ref()) {
            RedactTransform::Changed => {
                let rewritten = match serialize_json_bounded(&json, retained_ceiling) {
                    Ok(rewritten) => rewritten,
                    Err(()) => {
                        // A JSON string may require escaping on serialization,
                        // so even an aggregate argument payload at the byte cap
                        // can exceed the final body limit. Clear the skip state
                        // and let the terminal re-check fail closed.
                        self.clear_response_hash(ctx);
                        if let Some(state) = ctx.plugin_state_opt_mut() {
                            state.ai_tool_governor_call_hashes.remove(&self.instance_id);
                        }
                        return None;
                    }
                };
                // Re-record the governed identities for the final re-check: a
                // call is carried over only when its PRE-redaction identity is
                // one `on_response_body` recorded (consumed as a multiset), and
                // it is carried over under its post-redaction identity so this
                // plugin's own `[REDACTED_TOOL_ARG:…]` form is not re-matched.
                // A call introduced or changed since governance stays
                // unrecorded and is governed by `on_final_response_body`.
                // Approval-capable siblings keep their correlation-aware
                // identities and still require re-approval when those fields
                // change.
                let provider = self.resolve_response_provider(ctx, &json);
                let model = json
                    .get("model")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let corr = self.correlation(ctx, model, provider.as_deref());
                let context = correlation_digest(&corr);
                let post_redaction_calls = extract_response_tool_calls(&json).calls;
                let mut remaining = governed_call_counts(ctx, self.instance_id);
                let mut authorized: Vec<String> = Vec::new();
                // Tools redacted here that governance has not reported yet.
                let mut newly_redacted: Vec<&str> = Vec::new();
                let mut all_authorized = pre_redaction_calls.len() == post_redaction_calls.len();
                if all_authorized {
                    for (before, after) in pre_redaction_calls.iter().zip(&post_redaction_calls) {
                        let identity = self.governed_call_identity_hash(&context, before);
                        match remaining.get_mut(&identity) {
                            Some(count) if *count > 0 => {
                                *count -= 1;
                                authorized.push(self.governed_call_identity_hash(&context, after));
                            }
                            _ => {
                                all_authorized = false;
                                if before.raw_args != after.raw_args {
                                    newly_redacted.push(after.name.as_str());
                                }
                            }
                        }
                    }
                }
                self.write_transform_redactions(ctx, &newly_redacted);
                if let Some(state) = ctx.plugin_state_opt_mut() {
                    state.ai_tool_governor_call_hashes.remove(&self.instance_id);
                }
                record_governed_identities(ctx, self.instance_id, &authorized);
                // Only an unchanged, fully governed input lets the final
                // re-check skip the redacted body by hash; otherwise it runs
                // and governs whatever was not carried over above.
                if input_unchanged && all_authorized {
                    self.set_response_hash(ctx, sha256_hex_bytes(&rewritten));
                } else {
                    self.clear_response_hash(ctx);
                }
                Some(rewritten)
            }
            RedactTransform::AmplificationFailed => {
                // Do not forward unredacted secrets under a skipped final
                // re-check: clear the governed hash and call-identity ledger so
                // `on_final_response_body` re-evaluates with redaction
                // unavailable and fails closed.
                self.clear_response_hash(ctx);
                if let Some(state) = ctx.plugin_state_opt_mut() {
                    state.ai_tool_governor_call_hashes.remove(&self.instance_id);
                }
                None
            }
            RedactTransform::Unchanged => None,
        }
    }

    fn on_response_body_transformed(
        &self,
        _ctx: &mut RequestContext,
        response_headers: &mut HashMap<String, String>,
    ) {
        // Lifecycle `finalize_response_body_transformation` already invalidates
        // content-bound validators before this hook. Re-run for defense in depth
        // and for direct unit-test callers that exercise the plugin hook alone:
        // a `redact_args` rewrite must never leave ETag / Content-Digest /
        // Repr-Digest / Last-Modified describing the pre-redaction bytes.
        super::invalidate_content_bound_response_headers(response_headers);
    }

    fn requires_replay_response_body_transform(&self, ctx: &RequestContext) -> bool {
        ctx.plugin_state().is_some_and(|state| {
            state
                .ai_tool_governor_replay_redactions
                .contains(&self.instance_id)
        })
    }

    /// Re-run the deterministic response policy on the FINAL client-visible body.
    ///
    /// `on_response_body` governs the raw backend body, but `response_transformer`
    /// (4000) and other `transform_response_body` hooks run afterward and can add
    /// or rewrite JSON fields — injecting a denied `choices[].message.tool_calls[]`
    /// into a response the governor already cleared. This hook re-evaluates the
    /// final body so such an injection is fail-closed before delivery. When a
    /// later transform (e.g. the `compression` plugin) encoded the body, it is
    /// decompressed with the gateway's own encoding and re-checked, so an
    /// injected-then-compressed tool call cannot slip through. Redaction is no
    /// longer possible on this path (the redaction transform already ran), so a
    /// `redact_args` match here fails closed rather than forwarding the secret.
    async fn on_final_response_body(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        if !self.enabled || !self.inspect.any_buffered_response() {
            return PluginResult::Continue;
        }
        if !(200..300).contains(&response_status) {
            return PluginResult::Continue;
        }
        if body.is_empty() {
            return PluginResult::Continue;
        }

        // Unchanged since `on_response_body` governed the raw backend body: no
        // transform rewrote it, so re-governing would only risk a duplicate
        // approval webhook. This hash-skip runs BEFORE the `governs_buffered_json`
        // gate so an unchanged SSE body — governed by `on_response_body` when the
        // buffering came from OUTSIDE this plugin, regardless of whether the
        // request was streaming — is not re-governed (no duplicate webhook).
        let final_hash = sha256_hex_bytes(body);
        if self.response_hash(ctx) == Some(final_hash.as_str()) {
            return PluginResult::Continue;
        }

        let content_type = header_value(response_headers, "content-type").unwrap_or("");
        // Framed gRPC/gRPC-Web wire frames are out of scope on the final
        // re-check too (same gate as `on_response_body`): a buffered framed
        // body must not be size- or shape-rejected by a governor that never
        // inspects it.
        if is_framed_grpc_content_type(content_type) {
            return PluginResult::Continue;
        }
        let json_ct =
            is_json_content_type(content_type) || is_json_records_media_type(content_type);

        // Same opaque/event-stream posture as `on_response_body`, for a final
        // body that hook never judged: a synthetic response, or a transform or
        // relabel that changed the bytes (the unchanged backend body was
        // hash-skipped above).
        if let Some(reason) = self.uninspectable_streamed_body_reason(
            ctx,
            content_type,
            content_encoding_value(response_headers).is_some(),
            body,
        ) {
            return self.uninspectable_governed_response(ctx, reason);
        }

        // Buffered-SSE parity for the final re-check (mirrors
        // `on_response_body`), shape first then label: a transform can rewrite
        // an SSE body (hash changed above) or strip/relabel its content type,
        // so an SSE-SHAPED unencoded final body — or an SSE-LABELED one that
        // is not JSON-shaped — is re-governed through the buffered-SSE path
        // with the same fail-closed semantics (ungovernable calls,
        // redact-unavailable). An SSE-labeled JSON-SHAPED body is mislabeled
        // Chat Completions JSON and falls through to the JSON re-check below
        // instead of bypassing it. Encoded bytes never look like SSE; the
        // content-encoding branch below applies the same checks to the
        // DECODED bytes.
        //
        // This SSE branch runs BEFORE the `governs_buffered_json` gate below,
        // exactly as `on_response_body` routes `looks_like_sse` bodies before
        // its own `governs_buffered_json` gate: an SSE body buffered OUTSIDE
        // this plugin (a `response_transformer` body rule, `response_body_mode:
        // Buffer`, or another plugin) is governed regardless of whether the
        // request was streaming, so a later transform that injects/relabels an
        // SSE `data:` frame with a denied tool call — even when only
        // `streaming_response_tool_calls` is enabled and the request is
        // non-streaming — is fail-closed re-checked here instead of escaping via
        // the JSON-fallback streaming gate.
        if content_encoding_value(response_headers).is_none()
            && (looks_like_sse(body)
                || (is_event_stream_content_type(content_type) && !looks_like_json(body)))
        {
            return self.govern_buffered_sse(ctx, body).await;
        }

        // Encoded-SSE parity for the final re-check, BEFORE the
        // `governs_buffered_json` gate — the encoded mirror of the unencoded
        // SSE branch above. Compressed bytes never look like SSE, so the
        // decoded-shape check must run on the DECODED bytes; but a blanket
        // decode-before-gate would add a decompress to every ordinary
        // non-streaming JSON response. Scope it to the ONLY case that needs it:
        // an encoded body under a config that governs STREAMING tool calls.
        // There a later transform can inject an SSE `data:` frame with a denied
        // call AND compress it (e.g. under a compressible `text/plain` relabel)
        // on a NON-streaming request, where `governs_buffered_json` is false —
        // so the decoded `looks_like_sse` check below would never be reached and
        // the injected-then-compressed call would escape governance. Ordinary
        // `response_tool_calls` JSON traffic keeps decoding on its own branch
        // (after the gate), so it is not decoded twice here.
        //
        // The single decode performed here is REUSED by the JSON re-check below
        // (threaded through `decoded_encoded`) so an encoded body is never
        // decompressed twice.
        //
        // Any encoded body on this streaming-governance path that cannot be
        // decoded is uninspectable regardless of its label. A relabel such as
        // `text/plain` cannot prove the opaque bytes do not contain denied SSE
        // frames, so reject before the JSON-only request gate below.
        let wire_encoding = content_encoding_value(response_headers);
        let mut decoded_encoded: Option<Vec<u8>> = None;
        if let Some(encoding) = wire_encoding
            && self.inspect.streaming_response_tool_calls
        {
            if let Some(decoded) = decompress_within_limit(encoding, body) {
                // Event-stream framing or opaque bytes behind the encoding:
                // judged BEFORE the hash skip below, which can match a decoded
                // hash the buffered SSE route recorded for these same bytes.
                if let Some(reason) = self.uninspectable_decoded_body_reason(ctx, &decoded) {
                    return self.uninspectable_governed_response(ctx, reason);
                }
                // Compression-only rewrite of an already-governed body: decoded
                // bytes match the recorded hash, so skip (no duplicate approval
                // webhook), regardless of the request-streaming gate.
                if self.response_hash(ctx) == Some(sha256_hex_bytes(&decoded).as_str()) {
                    return PluginResult::Continue;
                }
                // Encoded-SSE shape check on the DECODED bytes, ungated by
                // `governs_buffered_json` — matching the unencoded SSE branch. An
                // SSE-labeled body that decodes to JSON-shaped bytes is mislabeled
                // Chat Completions JSON and takes the gated JSON re-check instead.
                if looks_like_sse(&decoded)
                    || (is_event_stream_content_type(content_type) && !looks_like_json(&decoded))
                {
                    return self.govern_buffered_sse(ctx, &decoded).await;
                }
                // Not SSE-shaped: keep the decoded bytes for the JSON re-check below
                // (which is gated) so the body is not decompressed a second time.
                decoded_encoded = Some(decoded);
            } else {
                return self.uninspectable_governed_response(
                    ctx,
                    "SSE response body has a content-encoding that cannot be inspected",
                );
            }
        }

        // Mirror `on_response_body`'s post-SSE gate: a streaming-only config
        // re-checks a buffered JSON body (and the encoded-body decode below)
        // only for a streaming request's SSE fallback or a stream of JSON
        // records, never an ordinary non-streaming JSON response. The
        // SSE-shaped/labelled branches above are deliberately NOT gated by
        // this, matching `on_response_body`.
        let plaintext = decoded_encoded.as_deref().unwrap_or(body);
        if !self.governs_json_body(ctx, content_type, plaintext) {
            return PluginResult::Continue;
        }

        // Plaintext parse first: covers unencoded bodies and a spurious
        // `Content-Encoding` header a header rule added without encoding the
        // bytes. Header relabeling must not disable the re-check, so a
        // JSON-shaped body is inspected even when a transform rewrote the
        // content type (mirrors `on_response_body`).
        if json_ct || looks_like_json(body) {
            // Duplicate-member screen of the client-visible bytes before the
            // terminal re-check evaluates them.
            if body.len() <= MAX_PARSE_BYTES
                && ctx.json_scan_memo.ambiguity(strip_json_bom(body)).is_some()
            {
                return self.uninspectable_governed_response(ctx, AMBIGUOUS_RESPONSE_JSON);
            }
            if let Some(json) = parse_json_within_limit(body) {
                return self.govern_final_response(ctx, &json).await;
            }
        }

        // When a later transform encoded the final body (e.g. the `compression`
        // plugin — which compresses `text/*` too), decode FIRST and gate on the
        // DECODED bytes: compressed bytes never look like JSON, so gating on
        // the encoded bytes plus a relabeled `Content-Type` would skip the
        // re-check entirely and forward an injected-then-compressed denied
        // call uninspected.
        if let Some(encoding) = wire_encoding {
            // Reuse the decode already performed for the encoded-SSE check when a
            // streaming-governing config took that path; otherwise (a
            // `response_tool_calls`-only config) decode now, here, on its own
            // branch — so ordinary non-streaming JSON traffic is not decoded
            // before the gate above.
            let decoded = match decoded_encoded {
                Some(decoded) => decoded,
                None => {
                    let Some(decoded) = decompress_within_limit(encoding, body) else {
                        // Unsupported/undecodable encoding (e.g. `deflate`,
                        // corrupt gzip/br/zstd), or decoded output past the parse
                        // limit: cannot verify a later transform did not inject a
                        // governed call. Header-time buffering already treated
                        // every non-framed-gRPC label (JSON, SSE, `text/plain`,
                        // missing, relabeled) as governable on this route, so the
                        // same posture applies here: fail closed in enforce mode,
                        // forward in dry-run — a relabel must not downgrade an
                        // uninspectable encoded body from fail-closed to forward.
                        // Framed gRPC/gRPC-Web wire frames already returned at the
                        // top of this hook and never reach this posture.
                        return self.uninspectable_governed_response(
                            ctx,
                            "response body has a content-encoding that cannot be inspected",
                        );
                    };
                    decoded
                }
            };
            // Compression-only rewrite of an already-governed body: the decoded
            // bytes match the hash `on_response_body` recorded, so skip to avoid
            // a duplicate approval webhook (which a one-shot approval service
            // could deny, turning an allowed response into a 502). (Already
            // checked for the streaming-config early-decode path above; repeated
            // here for the `response_tool_calls`-only decode-now path.)
            if self.response_hash(ctx) == Some(sha256_hex_bytes(&decoded).as_str()) {
                return PluginResult::Continue;
            }
            // Buffered-SSE parity on the DECODED bytes: a compressed SSE body
            // (the `compression` plugin compresses `text/*` too) must be
            // re-governed, not skipped by the JSON-shape gate below — while an
            // SSE-labeled body that decodes to JSON-shaped bytes is mislabeled
            // Chat Completions JSON and takes the JSON re-check instead. (A
            // streaming-governing config already handled the SSE shape above;
            // this covers the `response_tool_calls`-only decode-now path.)
            if looks_like_sse(&decoded)
                || (is_event_stream_content_type(content_type) && !looks_like_json(&decoded))
            {
                return self.govern_buffered_sse(ctx, &decoded).await;
            }
            // Content-type / JSON-shape gates against the DECODED bytes.
            if !json_ct && !looks_like_json(&decoded) {
                return PluginResult::Continue;
            }
            // Duplicate-member screen on the DECODED client-visible bytes.
            if ctx
                .json_scan_memo
                .ambiguity(strip_json_bom(&decoded))
                .is_some()
            {
                return self.uninspectable_governed_response(ctx, AMBIGUOUS_RESPONSE_JSON);
            }
            let Some(json) = parse_json_within_limit(&decoded) else {
                // Decoded but not one JSON document. Unless it is a readable
                // record stream, a transform may have injected a governed call.
                return self
                    .govern_json_records(ctx, content_type, &decoded, true)
                    .await;
            };
            return self.govern_final_response(ctx, &json).await;
        }

        // Unencoded and not parseable plaintext JSON.
        if !json_ct && !looks_like_json(body) {
            // Plaintext but not JSON: `on_response_body` already governed the
            // original backend body.
            return PluginResult::Continue;
        }
        if body.len() > MAX_PARSE_BYTES {
            // A later transform grew the (hash-changed) plaintext body past the
            // inspectable limit: fail closed like the `on_response_body` path so
            // padding cannot smuggle a denied tool call past enforce policy.
            return self.uninspectable_governed_response(
                ctx,
                "response body exceeds the inspectable size limit after transforms",
            );
        }
        // JSON-labeled/shaped plaintext within the limit that is not one
        // document: the same outcomes as `on_response_body`. Malformed bytes
        // are forwarded, because rejecting every unparseable JSON-labeled
        // response on a shared proxy would break unrelated routes.
        self.govern_json_records(ctx, content_type, body, false)
            .await
    }

    // --- Streaming response path ------------------------------------------

    fn requires_response_stream_hooks(&self) -> bool {
        self.enabled && self.inspect.streaming_response_tool_calls
    }

    fn forces_reqwest_dispatch(&self, ctx: &RequestContext) -> bool {
        // Prefer reqwest for requests already known to produce inspected SSE.
        // Inspector correctness no longer depends on this pin: direct-H2 and
        // native-H3 response arms drive the same inspector chain.
        self.enabled
            && self.inspect.streaming_response_tool_calls
            && (is_sse_request(ctx)
                || ctx.metadata.get("ai_request_streaming").map(String::as_str) == Some("true")
                || ctx.metadata.get(STREAM_REQUESTED_KEY).map(String::as_str) == Some("true"))
    }

    /// The streaming inspector accumulates every provider tool-call shape this
    /// plugin understands: OpenAI `choices[].delta.tool_calls` (and the legacy
    /// `delta.function_call`), Anthropic `content_block_start` /
    /// `content_block_delta` (`input_json_delta`), Cohere v2 `tool-call-start`
    /// / `tool-call-delta`, and Google `candidates[].content.parts[]
    /// .functionCall`. A frame that carries a live tool-call marker none of
    /// those claim is an unreadable shape and takes the
    /// `unknown_shape_action` posture (default: cut the stream in enforce).
    ///
    /// Composition with `ai_stream_router` is a STAGE relationship, not a
    /// priority one: response-stream inspectors are sorted by
    /// `ResponseStreamInspectorStage` in `chain_response_stream_inspectors`,
    /// and every `ai_stream_router` normalizer declares `Normalize`, which
    /// sorts before this plugin's default `Inspect`. So when a router is
    /// present the governor sees NORMALIZED OpenAI chunks, and when it is
    /// absent the governor reads the provider-native frames directly. The
    /// request-side priorities (2978 vs 2984) do not order these inspectors.
    ///
    /// The proxy drives this inspector on reqwest, direct-H2, and native-H3
    /// streaming responses. Request-body transforms are finalized before the
    /// response buffer/stream and transport decisions, so a transformed
    /// `stream` marker is visible to both policy checks.
    fn response_stream_inspector(
        &self,
        ctx: &RequestContext,
        response_status: u16,
        content_type: Option<&str>,
    ) -> Option<Box<dyn ResponseStreamInspector>> {
        if !self.enabled || !self.inspect.streaming_response_tool_calls {
            return None;
        }
        if !(200..300).contains(&response_status) {
            return None;
        }
        // Attach on an SSE label (the normal case) — and ALSO on a
        // STREAM-MARKED governed request regardless of the response content
        // type: a `request_transformer` can add `"stream": true` AFTER the
        // proxy's buffer/dispatch decisions, so the backend's plain
        // `application/json` SSE fallback (which can carry denied
        // `choices[].message.tool_calls[]`) is delivered on the STREAMING
        // path where the buffered hooks never run. The shape sniff then
        // routes a JSON-shaped stream into hold-in-full/govern-at-EOF, real
        // SSE into normal streaming governance, and opaque bytes fail closed
        // — so the widened attach never weakens inspection. The stream-marker
        // gate keeps ordinary non-streaming traffic inspector-free, and
        // framed gRPC/gRPC-Web wire frames stay out of scope (owned by the
        // gRPC machinery — attaching would opaque-cut them in enforce).
        if !content_type.is_some_and(is_event_stream_content_type) {
            if !request_is_streaming(ctx) {
                return None;
            }
            if content_type.is_some_and(is_framed_grpc_content_type) {
                return None;
            }
        }
        let model = ctx
            .metadata
            .get(STREAM_MODEL_KEY)
            .or_else(|| ctx.metadata.get("ai_model"))
            .cloned();
        let provider = federation_provider(ctx);
        let corr = self.correlation(ctx, model, provider.as_deref());
        let stream_metadata = if self.engine.observability.emit_metadata
            && let Some(handoff) = ctx.response_stream_handoff()
        {
            let slot: StreamMetadataSlot = Arc::new(std::sync::Mutex::new(HashMap::new()));
            handoff.publish(self.stream_handoff_key, Arc::clone(&slot));
            Some(slot)
        } else {
            None
        };
        Some(Box::new(ToolCallStreamInspector::new(
            Arc::clone(&self.engine),
            corr,
            Arc::clone(&ctx.plugin_http_call_ns),
            stream_metadata,
        )))
    }

    async fn on_response_stream_terminated(
        &self,
        ctx: &mut RequestContext,
        _response_status: u16,
        _outcome: &crate::proxy::deferred_log::BodyOutcome,
    ) {
        if !self.engine.observability.emit_metadata {
            return;
        }
        let Some(slot) = ctx
            .response_stream_handoff()
            .and_then(|handoff| handoff.take::<StreamMetadataCell>(self.stream_handoff_key))
        else {
            return;
        };
        let pending = match slot.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        };
        Self::merge_stream_metadata(&mut ctx.metadata, &pending);
    }
}

/// Test-only observability — exposed for unit tests (the approval cache is
/// otherwise unobservable from outside the plugin).
#[doc(hidden)]
#[allow(dead_code)] // used only by tests/
impl AiToolGovernor {
    pub fn approval_cache_len(&self) -> usize {
        self.engine.approval_cache.len()
    }

    pub fn approval_cache_max_entries() -> usize {
        MAX_APPROVAL_CACHE_ENTRIES
    }

    /// Cache a decision exactly as a returned approval webhook does. Returns
    /// how many entries the capacity purge visited.
    #[cfg(feature = "test-support")]
    pub fn cache_approval_for_tests(&self, key: &str, allowed: bool, ttl: Duration) -> usize {
        self.engine.cache_approval(key.to_string(), allowed, ttl)
    }

    /// The cached decision under `key`, expired or not.
    #[cfg(feature = "test-support")]
    pub fn cached_approval_for_tests(&self, key: &str) -> Option<bool> {
        self.engine.approval_cache.get(key).map(|entry| entry.0)
    }

    /// Maximum distinct values one `ai_tool_governor.*` observation ledger
    /// retains across every batch of a request or response stream.
    pub fn max_metadata_ledger_entries() -> usize {
        MAX_METADATA_LEDGER_ENTRIES
    }

    /// Maximum UTF-8 bytes one observation ledger retains, delimiters included.
    pub fn max_metadata_ledger_bytes() -> usize {
        MAX_METADATA_LEDGER_BYTES
    }

    /// Maximum UTF-8 bytes retained from a single observation value, before the
    /// truncation marker.
    pub fn max_metadata_value_bytes() -> usize {
        MAX_METADATA_VALUE_BYTES
    }

    /// Metadata key naming how many distinct observations a capped ledger
    /// dropped.
    pub fn observations_omitted_key() -> &'static str {
        OBSERVATIONS_OMITTED_KEY
    }

    /// Marker appended to an observation value shortened at
    /// [`AiToolGovernor::max_metadata_value_bytes`].
    pub fn metadata_value_truncation_marker() -> &'static str {
        METADATA_VALUE_TRUNCATION_MARKER
    }

    /// Production whole-batch approval deadline ceiling (exactly 30s).
    pub fn max_approval_batch_deadline() -> Duration {
        MAX_APPROVAL_BATCH_DEADLINE
    }

    /// Maximum approval webhook calls one batch keeps in flight at once.
    pub fn max_concurrent_approvals() -> usize {
        MAX_CONCURRENT_APPROVALS
    }

    /// Drive the live inspector's incremental SSE event-boundary scan over
    /// `chunks` as they would arrive, returning the bytes examined (the span
    /// from each resume point to the end of the buffer, an upper bound) and
    /// the end offset of every event found, relative to the buffer it was
    /// drained from.
    pub fn sse_event_scan_work_for_tests(chunks: &[&[u8]]) -> (usize, Vec<usize>) {
        let mut buffer: Vec<u8> = Vec::new();
        let mut scan_from = 0usize;
        let mut work = 0usize;
        let mut ends = Vec::new();
        for chunk in chunks {
            buffer.extend_from_slice(chunk);
            loop {
                work = work.saturating_add(buffer.len().saturating_sub(scan_from));
                let (found, resume) = next_event_end_from(&buffer, scan_from);
                let Some(end) = found else {
                    scan_from = resume;
                    break;
                };
                ends.push(end);
                buffer.drain(..end);
                scan_from = 0;
            }
        }
        (work, ends)
    }

    /// Advance the approval-batch deadline clock without sleeping. Used to
    /// prove cumulative budget exhaustion deterministically while the
    /// production ceiling remains [`MAX_APPROVAL_BATCH_DEADLINE`].
    pub fn advance_approval_clock_for_tests(&self, duration: Duration) {
        let millis = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        let _ = self.engine.approval_clock_offset_ms.try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |current| Some(current.saturating_add(millis)),
        );
    }
}

// ---------------------------------------------------------------------------
// Streaming inspector
// ---------------------------------------------------------------------------

/// Slot for one accumulating call within a choice: an indexed
/// `delta.tool_calls[]` entry, or the single implicit call the legacy
/// `functions` API streams as `delta.function_call`. A distinct variant (not a
/// sentinel tool index) so a hostile `tool_calls[].index` can never collide
/// with — and merge into — the legacy slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ToolSlot {
    Indexed(usize),
    LegacyFunctionCall,
    /// Anthropic `content_block_start` / `content_block_delta` tool_use block
    /// at this content-block index. A distinct variant so an Anthropic block
    /// index can never merge with an OpenAI `tool_calls[].index` slot on a
    /// mixed or hostile frame.
    AnthropicBlock(usize),
    /// Cohere v2 `tool-call-start` / `tool-call-delta` event at this index.
    CohereIndex(usize),
    /// OpenAI Responses output item at this `output_index` that calls a tool
    /// ([`responses_call_input_key`]).
    ResponsesItem(usize),
    /// A provider-COMPLETE call that arrives whole in one frame (Google
    /// `functionCall`). Each occurrence is allocated a fresh ordinal, so two
    /// identical parts in successive chunks are two calls rather than one
    /// concatenated `safedanger`.
    Complete(usize),
}

/// Accumulates OpenAI streaming tool-call deltas — modern
/// `choices[].delta.tool_calls` and the legacy `choices[].delta.function_call`
/// (one implicit call per choice) — into complete tool calls, keyed by
/// `(choice_index, slot)` with a positional fallback when `index` is absent.
#[derive(Default)]
struct StreamingToolCallAccumulator {
    calls: Vec<((usize, ToolSlot), StreamingCall)>,
    positions: HashMap<(usize, ToolSlot), usize>,
    /// A frame carried a MALFORMED tool-call container (an OpenAI `tool_calls`
    /// present but not a JSON array, an Anthropic/Cohere tool event with no
    /// usable block index, an Anthropic `tool_use` block that seeds a
    /// non-empty `input` the `input_json_delta` fragments cannot be appended
    /// to, or a Google `functionCall` with no name): its entries cannot be
    /// accumulated, so the batch is ungovernable — the SSE mirror of the
    /// buffered `extract_response_tool_calls` non-array case (round 10).
    /// Enforce cuts the stream; dry-run releases.
    malformed: bool,
    /// Monotonic ordinal for [`ToolSlot::Complete`] allocation.
    next_complete_slot: usize,
    /// The [`responses_call_input_key`] of the call at each `output_index` of an
    /// OpenAI Responses stream (see [`Self::responses_slot`]).
    responses_input_keys: HashMap<usize, &'static str>,
}

#[derive(Default)]
struct StreamingCall {
    name: String,
    arguments: String,
    /// Stable protocol call id observed for this slot, when present.
    call_id: Option<String>,
    /// Whether any fragment has already been accumulated for this slot. An ID
    /// introduced only after an untagged fragment is an identity change, not a
    /// stable initial identity; fail closed rather than merge the two shapes.
    saw_fragment: bool,
    /// A tool-call delta supplied `function.arguments` as a non-string JSON
    /// value (object/array/number). Those bytes are not accumulated, so the
    /// call cannot be policy-checked and must be treated as ungovernable.
    non_string_args: bool,
    /// True when this slot saw conflicting call ids, an id change, or a
    /// duplicate index in a single frame — fail closed rather than merging
    /// distinct calls into one synthetic policy identity.
    ambiguous_identity: bool,
    /// The opening block carried the whole argument document, an event of an
    /// OpenAI Responses stream gave the finished one, or an Anthropic or a Cohere
    /// event ended the call. A fragment after any of these, or before the first,
    /// is no part of that document, so it makes the call unreadable.
    whole_arguments: bool,
    /// The opening block carried an empty argument document. It is the document
    /// of the call when no fragment follows.
    empty_arguments: bool,
    /// An Anthropic block has opened this slot. A second one at the same index
    /// is another call, whose name must not be joined to the first.
    opened: bool,
}

impl StreamingToolCallAccumulator {
    /// Accumulate every provider streaming tool-call shape this plugin
    /// understands from one frame. Each provider arm is independently gated on
    /// its own discriminator, so a frame that is not that provider's is a
    /// no-op rather than a misread.
    fn push_frame(&mut self, frame: &Value) {
        self.push_openai_frame(frame);
        self.push_anthropic_frame(frame);
        self.push_cohere_frame(frame);
        self.push_gemini_frame(frame);
        self.push_responses_frame(frame);
    }

    /// OpenAI Responses streaming events, accumulated per `output_index`:
    ///
    /// - `response.output_item.added` with a call item
    ///   ([`responses_call_input_key`]) opens the call (name, `call_id`, and any
    ///   initial input);
    /// - `response.function_call_arguments.delta` and
    ///   `response.custom_tool_call_input.delta` append `delta`;
    /// - the `.done` events of both, `response.output_item.done`,
    ///   and every `response.*` event that embeds the `response` object (the
    ///   call items of its `output[]`, e.g. `response.completed`) restate the
    ///   COMPLETE call. A client may act on any of these, so each restatement
    ///   must match what the deltas built exactly — a different name or
    ///   arguments makes the batch ungovernable (fail closed). A restatement of
    ///   a call no earlier event opened is accumulated as a complete call.
    fn push_responses_frame(&mut self, frame: &Value) {
        let Some(kind) = frame.get("type").and_then(Value::as_str) else {
            return;
        };
        if !kind.starts_with("response.") {
            return;
        }
        match kind {
            "response.output_item.added" | "response.output_item.done" => {
                if let Some((item, input_key)) = frame
                    .get("item")
                    .and_then(|item| Some((item, responses_call_input_key(item)?)))
                {
                    match block_output_index(frame) {
                        Some(index) if kind == "response.output_item.added" => {
                            self.open_responses_call(index, item, input_key);
                        }
                        Some(index) => {
                            self.restate_responses_call(
                                index,
                                input_key,
                                item.get("name"),
                                item.get(input_key),
                            );
                        }
                        None => self.malformed = true,
                    }
                }
            }
            "response.function_call_arguments.delta" | "response.custom_tool_call_input.delta" => {
                let input_key = if kind == "response.function_call_arguments.delta" {
                    "arguments"
                } else {
                    "input"
                };
                match block_output_index(frame) {
                    Some(index) => {
                        let slot = self.responses_slot(index, input_key);
                        if !self.positions.contains_key(&(0usize, slot)) {
                            // Argument bytes for a call no event opened: the call
                            // stays never-named and therefore ungovernable.
                            self.malformed = true;
                        }
                        self.push_delta(0, slot, None, None, frame.get("delta"));
                    }
                    None => self.malformed = true,
                }
            }
            "response.function_call_arguments.done" | "response.custom_tool_call_input.done" => {
                let input_key = if kind == "response.function_call_arguments.done" {
                    "arguments"
                } else {
                    "input"
                };
                match block_output_index(frame) {
                    Some(index) => {
                        self.restate_responses_call(
                            index,
                            input_key,
                            frame.get("name"),
                            frame.get(input_key),
                        );
                    }
                    None => self.malformed = true,
                }
            }
            _ => {}
        }
        // Lifecycle events (`response.created`, `response.in_progress`,
        // `response.completed`, `response.incomplete`, `response.failed`) embed
        // the response object; its `output[]` restates every finished call.
        match frame
            .get("response")
            .and_then(|response| response.get("output"))
        {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) => {
                for (index, item) in items.iter().enumerate() {
                    if let Some(input_key) = responses_call_input_key(item) {
                        self.restate_responses_call(
                            index,
                            input_key,
                            item.get("name"),
                            item.get(input_key),
                        );
                    }
                }
            }
            Some(_) => self.malformed = true,
        }
    }

    /// The slot of the call at `index`, for an event of the kind of call whose
    /// input is in `input_key`. A client reads an item from the events of its own
    /// kind only, so the events of two kinds are never put together: they make the
    /// batch ungovernable.
    fn responses_slot(&mut self, index: usize, input_key: &'static str) -> ToolSlot {
        let first = *self.responses_input_keys.entry(index).or_insert(input_key);
        if first != input_key {
            self.malformed = true;
        }
        ToolSlot::ResponsesItem(index)
    }

    /// `response.output_item.added`: open the call at `index`. A second open of
    /// the same index is an identity change, never a continuation.
    fn open_responses_call(&mut self, index: usize, item: &Value, input_key: &'static str) {
        let slot = self.responses_slot(index, input_key);
        if self.positions.contains_key(&(0usize, slot)) {
            self.malformed = true;
            return;
        }
        let call_id = match item.get("call_id").or_else(|| item.get("id")) {
            None | Some(Value::Null) => None,
            Some(Value::String(id)) if !id.is_empty() => Some(id.as_str()),
            Some(_) => {
                self.malformed = true;
                None
            }
        };
        self.push_delta(0, slot, call_id, item.get("name"), item.get(input_key));
    }

    /// A complete restatement of the call at `index`. Matches what was
    /// accumulated exactly, or the batch is ungovernable. Creates the call when
    /// no earlier event opened it. A client may act on it at once, so it takes no
    /// more input.
    fn restate_responses_call(
        &mut self,
        index: usize,
        input_key: &'static str,
        name: Option<&Value>,
        arguments: Option<&Value>,
    ) {
        let key: (usize, ToolSlot) = (0, self.responses_slot(index, input_key));
        let existing_position = self.positions.get(&key).copied();
        let Some(position) = existing_position else {
            self.push_delta(0, key.1, None, name, arguments);
            self.entry(0, key.1).whole_arguments = true;
            return;
        };
        let existing = &mut self.calls[position].1;
        existing.whole_arguments = true;
        let name_conflicts = name.is_some_and(|name| name.as_str() != Some(existing.name.as_str()));
        let arguments_conflict = arguments
            .is_some_and(|arguments| arguments.as_str() != Some(existing.arguments.as_str()));
        if name_conflicts || arguments_conflict {
            self.malformed = true;
        }
    }

    /// OpenAI (and every OpenAI-compatible backend): `choices[].delta.tool_calls`
    /// plus the legacy `choices[].delta.function_call`.
    fn push_openai_frame(&mut self, frame: &Value) {
        let Some(choices) = frame.get("choices").and_then(Value::as_array) else {
            return;
        };
        // Length ≤ 1 cannot contain a duplicate index; skip the set entirely.
        let mut seen_choice_indexes =
            (choices.len() > 1).then(|| HashSet::with_capacity(choices.len()));
        for (cpos, choice) in choices.iter().enumerate() {
            let cidx = choice
                .get("index")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(cpos);
            if let Some(seen) = seen_choice_indexes.as_mut()
                && !seen.insert(cidx)
            {
                self.malformed = true;
            }
            let delta = choice.get("delta");
            let tool_calls =
                match classify_tool_calls_container(delta.and_then(|d| d.get("tool_calls"))) {
                    ToolCallsContainer::Array(items) => items,
                    // Present but not an array: cannot be accumulated. Flag the
                    // batch ungovernable (mirrors the buffered non-array case) so
                    // `finalize_checked()` fails closed in enforce.
                    ToolCallsContainer::Malformed => {
                        self.malformed = true;
                        &[]
                    }
                    ToolCallsContainer::None => &[],
                };
            // Duplicate `(choice, tool_index)` entries inside one frame are
            // ambiguous: concatenating them would merge independently addressed
            // calls (often with distinct ids) into one synthetic identity.
            // Length ≤ 1 cannot duplicate; skip the set allocation.
            let mut seen_indexes =
                (tool_calls.len() > 1).then(|| HashSet::with_capacity(tool_calls.len()));
            for (tpos, tc) in tool_calls.iter().enumerate() {
                let tidx = tc
                    .get("index")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(tpos);
                if let Some(seen) = seen_indexes.as_mut()
                    && !seen.insert(tidx)
                {
                    self.malformed = true;
                }
                let function = tc.get("function");
                let call_id = match tc.get("id") {
                    // Omitted and JSON null are the same continuation shape.
                    None | Some(Value::Null) => None,
                    Some(Value::String(id)) if !id.is_empty() => Some(id.as_str()),
                    // A present but empty/non-string identity is not the same as
                    // an omitted continuation fragment. Treat it as malformed
                    // so a backend cannot hide an index reuse behind an id the
                    // downstream runtime may interpret differently.
                    Some(_) => {
                        self.malformed = true;
                        None
                    }
                };
                self.push_delta(
                    cidx,
                    ToolSlot::Indexed(tidx),
                    call_id,
                    function.and_then(|f| f.get("name")),
                    function.and_then(|f| f.get("arguments")),
                );
            }
            // Legacy `functions` API: a backend streams the single implicit
            // call per choice as `delta.function_call` `{name, arguments}`
            // string deltas instead of `delta.tool_calls`. Accumulate it as a
            // governed call in its own slot so a denied legacy function call
            // cannot stream past the hold/deny/approval path ungoverned.
            if let Some(fc) = delta
                .and_then(|d| d.get("function_call"))
                .filter(|fc| !fc.is_null())
            {
                self.push_delta(
                    cidx,
                    ToolSlot::LegacyFunctionCall,
                    None,
                    fc.get("name"),
                    fc.get("arguments"),
                );
            }
        }
    }

    /// Anthropic Messages streaming: a `content_block_start` whose
    /// `content_block` [`is_typed_tool_use`] opens the call (name + stable id) at
    /// the frame's content-block `index`, and each `content_block_delta` whose
    /// `delta.type == "input_json_delta"` appends `delta.partial_json` bytes to
    /// that same block. A `message_start` whose `message.content` is already
    /// filled opens each such block at its position in the array.
    ///
    /// Text blocks (`text_delta`) are untouched, so ordinary prose still
    /// streams live. An `input_json_delta` at an index that never opened a
    /// `tool_use` block creates a never-named slot, which `finalize_checked`
    /// reports as ungovernable — the fail-closed outcome, not a silent drop.
    fn push_anthropic_frame(&mut self, frame: &Value) {
        let Some(kind) = frame.get("type").and_then(Value::as_str) else {
            return;
        };
        match kind {
            "message_start" => {
                for (index, block) in anthropic_message_start_blocks(frame).iter().enumerate() {
                    if is_typed_tool_use(block, "tool_use") {
                        self.open_anthropic_block(index, block);
                    }
                }
            }
            "content_block_start" => {
                let Some(block) = frame.get("content_block") else {
                    return;
                };
                if !is_typed_tool_use(block, "tool_use") {
                    return;
                }
                let Some(index) = block_index(frame) else {
                    self.malformed = true;
                    return;
                };
                self.open_anthropic_block(index, block);
            }
            "content_block_delta" => {
                let Some(delta) = frame.get("delta") else {
                    return;
                };
                if delta.get("type").and_then(Value::as_str) != Some("input_json_delta") {
                    return;
                }
                let Some(index) = block_index(frame) else {
                    self.malformed = true;
                    return;
                };
                self.push_delta(
                    0,
                    ToolSlot::AnthropicBlock(index),
                    None,
                    None,
                    delta.get("partial_json"),
                );
            }
            _ => {}
        }
    }

    /// Open the call of one Anthropic tool block at its content-block `index`.
    fn open_anthropic_block(&mut self, index: usize, block: &Value) {
        // Anthropic opens a tool_use block with an EMPTY `input` object
        // and streams the argument bytes as `input_json_delta`
        // fragments. A NON-empty seed object cannot be concatenated
        // with those string fragments, so it is ungovernable rather
        // than merged into a synthetic argument document.
        let seed = block
            .get("input")
            .filter(|input| !input.as_object().is_some_and(|o| o.is_empty()));
        // Anthropic documents that sequence only for a call the model
        // makes directly, not for one made by the code the model runs.
        // A block of a provider-run tool that opens with the whole
        // `input` is therefore checked as it is.
        let whole_arguments = seed
            .filter(|input| {
                input.is_object() && block.get("type").and_then(Value::as_str) != Some("tool_use")
            })
            .map(|input| Value::String(input.to_string()));
        if seed.is_some() && whole_arguments.is_none() {
            self.malformed = true;
        }
        let empty_arguments = seed.is_none() && block.get("input").is_some();
        let call_id = match block.get("id") {
            None | Some(Value::Null) => None,
            Some(Value::String(id)) if !id.is_empty() => Some(id.as_str()),
            Some(_) => {
                self.malformed = true;
                None
            }
        };
        let slot = ToolSlot::AnthropicBlock(index);
        if whole_arguments.is_some() && self.positions.contains_key(&(0, slot)) {
            self.malformed = true;
        }
        self.push_delta(
            0,
            slot,
            call_id,
            block.get("name"),
            whole_arguments.as_ref(),
        );
        let entry = self.entry(0, slot);
        if entry.opened {
            entry.ambiguous_identity = true;
        }
        entry.opened = true;
        entry.whole_arguments |= whole_arguments.is_some();
        entry.empty_arguments |= empty_arguments;
    }

    /// Cohere v2 streaming: `tool-call-start` carries
    /// `delta.message.tool_calls.function.name` (plus the call id) and each
    /// `tool-call-delta` appends `delta.message.tool_calls.function.arguments`
    /// for the same event `index`.
    fn push_cohere_frame(&mut self, frame: &Value) {
        let Some(kind) = frame.get("type").and_then(Value::as_str) else {
            return;
        };
        if kind != "tool-call-start" && kind != "tool-call-delta" {
            return;
        }
        let Some(index) = block_index(frame) else {
            self.malformed = true;
            return;
        };
        let Some(tool_call) = frame
            .get("delta")
            .and_then(|delta| delta.get("message"))
            .and_then(|message| message.get("tool_calls"))
        else {
            self.malformed = true;
            return;
        };
        let function = tool_call.get("function");
        let call_id = match tool_call.get("id") {
            None | Some(Value::Null) => None,
            Some(Value::String(id)) if !id.is_empty() => Some(id.as_str()),
            Some(_) => {
                self.malformed = true;
                None
            }
        };
        self.push_delta(
            0,
            ToolSlot::CohereIndex(index),
            call_id,
            function.and_then(|f| f.get("name")),
            function.and_then(|f| f.get("arguments")),
        );
    }

    /// Google Gemini streaming: each chunk carries WHOLE
    /// `candidates[].content.parts[].functionCall` objects rather than
    /// fragments, so every occurrence takes a fresh [`ToolSlot::Complete`]
    /// ordinal and its `args` object is recorded once. A `functionCall`
    /// without a usable name is ungovernable.
    fn push_gemini_frame(&mut self, frame: &Value) {
        let Some(candidates) = frame.get("candidates").and_then(Value::as_array) else {
            return;
        };
        for (cpos, candidate) in candidates.iter().enumerate() {
            let cidx = candidate
                .get("index")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(cpos);
            let Some(parts) = candidate
                .get("content")
                .and_then(|content| content.get("parts"))
                .and_then(Value::as_array)
            else {
                continue;
            };
            for part in parts {
                let Some(call) = gemini_function_call(part) else {
                    continue;
                };
                let Some(name) = call
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|name| !name.is_empty())
                else {
                    self.malformed = true;
                    continue;
                };
                // `args` arrives as a JSON OBJECT, not the string fragments the
                // delta providers stream. Serializing the already-parsed value
                // is exact and cannot reintroduce duplicate members.
                let arguments = call.get("args").map(Value::to_string).unwrap_or_default();
                let slot = ToolSlot::Complete(self.next_complete_slot);
                self.next_complete_slot = self.next_complete_slot.saturating_add(1);
                let entry = self.entry(cidx, slot);
                entry.name.push_str(name);
                entry.arguments.push_str(&arguments);
                entry.saw_fragment = true;
            }
        }
    }

    /// Accumulate one name/arguments delta onto the `(choice, slot)` call.
    /// A non-string name is ignored (the call stays never-named and therefore
    /// ungovernable); arguments present but not a string mean the bytes are not
    /// accumulated, so the call is marked ungovernable rather than evaluated
    /// against empty args. Conflicting or changing call ids mark the slot
    /// ambiguous so enforce mode fails closed instead of merging identities.
    fn push_delta(
        &mut self,
        choice: usize,
        slot: ToolSlot,
        call_id: Option<&str>,
        name: Option<&Value>,
        args: Option<&Value>,
    ) {
        let name_str = name.and_then(Value::as_str);
        let args_str = args.and_then(Value::as_str);
        let non_string_args = args.is_some() && args_str.is_none();
        let entry = self.entry(choice, slot);
        if entry.whole_arguments {
            entry.ambiguous_identity = true;
        }
        if let Some(id) = call_id.filter(|id| !id.is_empty()) {
            match &entry.call_id {
                None => {
                    if entry.saw_fragment {
                        entry.ambiguous_identity = true;
                    }
                    entry.call_id = Some(id.to_string());
                }
                Some(existing) if existing == id => {}
                Some(_) => entry.ambiguous_identity = true,
            }
        }
        if let Some(name) = name_str {
            entry.name.push_str(name);
        }
        if let Some(args) = args_str {
            entry.arguments.push_str(args);
        }
        if non_string_args {
            entry.non_string_args = true;
        }
        entry.saw_fragment = true;
    }

    /// Note the event that ends one call: Anthropic `content_block_stop`, or Cohere
    /// v2 `tool-call-end`. A client may run the call at once, so it takes no more
    /// input. The event has no part of a call, so [`frame_has_tool_calls`] is false
    /// for it and [`Self::push_frame`] does not get it.
    fn note_call_end(&mut self, frame: &Value) {
        let slot = match frame.get("type").and_then(Value::as_str) {
            Some("content_block_stop") => block_index(frame).map(ToolSlot::AnthropicBlock),
            Some("tool-call-end") => block_index(frame).map(ToolSlot::CohereIndex),
            _ => None,
        };
        let position = slot.and_then(|slot| self.positions.get(&(0, slot)).copied());
        if let Some(position) = position {
            self.calls[position].1.whole_arguments = true;
        }
    }

    fn entry(&mut self, choice: usize, slot: ToolSlot) -> &mut StreamingCall {
        let key = (choice, slot);
        let pos = match self.positions.get(&key).copied() {
            Some(pos) => pos,
            None => {
                let pos = self.calls.len();
                self.calls.push((key, StreamingCall::default()));
                self.positions.insert(key, pos);
                pos
            }
        };
        &mut self.calls[pos].1
    }

    /// Whether any delta has been accumulated for this choice index.
    fn has_choice(&self, choice: usize) -> bool {
        self.calls.iter().any(|((c, _), _)| *c == choice)
    }

    /// Whether every choice that produced tool-call deltas is in `finished`.
    fn choices_finished(&self, finished: &std::collections::HashSet<usize>) -> bool {
        self.calls.iter().all(|((c, _), _)| finished.contains(c))
    }

    /// Authoritative checked finalization for a sealed batch: each accumulated
    /// call's `arguments` string is screened for duplicate-member ambiguity at
    /// most once. Returns `Err` (ungovernable) when any call cannot be
    /// policy-checked — malformed container, missing name, non-string args,
    /// ambiguous identity, or duplicate-member arguments — otherwise the built
    /// governable calls. Both the live streaming finalizer and the buffered-SSE
    /// batch sealer consult this single choke point so their ungovernable
    /// semantics and argument-scan cost cannot drift. Duplicate-key argument
    /// failures are distinguished so dry-run can record an ambiguity
    /// observation without claiming enforcement.
    fn finalize_checked(&self) -> Result<Vec<ToolCall>, CheckedFinalizeError> {
        if self.malformed {
            return Err(CheckedFinalizeError::Ungovernable);
        }
        let mut out = Vec::with_capacity(self.calls.len());
        for (_, c) in &self.calls {
            if c.name.is_empty() || c.non_string_args || c.ambiguous_identity {
                return Err(CheckedFinalizeError::Ungovernable);
            }
            let arguments = if c.arguments.is_empty() && c.empty_arguments {
                "{}"
            } else {
                c.arguments.as_str()
            };
            // One ambiguity scan per call: an ambiguous arguments document
            // makes the whole batch ungovernable (same class as a missing name).
            if json_dup_keys::str_ambiguity(arguments).is_some() {
                return Err(CheckedFinalizeError::AmbiguousArguments);
            }
            out.push(ToolCall {
                name: c.name.clone(),
                parsed_args: serde_json::from_str(arguments).ok(),
                args_ambiguous: false,
                raw_args: arguments.to_string(),
                a2a_method: false,
            });
        }
        Ok(out)
    }
}

/// Why a sealed streaming batch cannot be policy-checked.
enum CheckedFinalizeError {
    /// At least one call's `arguments` JSON string carries duplicate object
    /// member names (advisory `GHSA-c78j-5w9p-cpq6`).
    AmbiguousArguments,
    /// Missing name, non-string args, malformed container, or ambiguous
    /// identity — generic ungovernable, distinct from duplicate-key ambiguity.
    Ungovernable,
}

/// Result of finalizing accumulated tool calls at a completion boundary.
enum Finalize {
    /// Held tool-call bytes were appended to the output; keep streaming.
    Released,
    /// Policy blocked: held bytes dropped; the caller must terminate the stream.
    Blocked,
}

/// Body shape of an inspected stream, sniffed once from the leading bytes via
/// [`sniff_stream_shape`] (ordinary SSE latency is untouched — no per-chunk
/// re-scan). A `text/event-stream`-labeled response can actually be a Chat
/// Completions JSON body a `response_transformer` relabeled: forwarding those
/// bytes as ordinary non-SSE trailing data would deliver a denied
/// `tool_calls[]` ungoverned, so a JSON-shaped stream (`{`/`[`) is held in
/// full and governed at end-of-stream like a buffered JSON body. Leading
/// bytes that are neither SSE-shaped nor JSON-shaped (gzip magic, other
/// compressed/binary output) mean the stream can never be inspected as SSE
/// and is held in full: enforce mode fails closed at end-of-stream, dry-run
/// releases it unchanged.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamBodyShape {
    /// Too few bytes to classify yet (whitespace, a partial BOM, an incomplete
    /// field line, or only colonless extension fields so far): hold until the
    /// shape resolves.
    Unknown,
    /// SSE-shaped: the normal SSE framing path.
    Sse,
    /// JSON-shaped: hold the whole body, govern at end-of-stream.
    Json,
    /// Neither SSE- nor JSON-shaped (e.g. compressed bytes whose
    /// `Content-Encoding` a transform stripped, or arbitrary binary under an
    /// SSE label): uninspectable — hold the whole body, fail closed at
    /// end-of-stream in enforce mode, release unchanged in dry-run.
    Opaque,
}

/// Shape verdict from sniffing the leading bytes of an inspected stream.
enum StreamSniff {
    /// Not enough bytes to decide yet.
    Inconclusive,
    Json,
    Sse,
    Opaque,
}

/// Sniff the body shape from the leading bytes. Real SSE always begins with a
/// syntactically valid field or comment line after an optional UTF-8 BOM and
/// leading whitespace. A field may omit `:` (its value is then empty), so
/// printable ASCII extension fields such as `x` are skipped until a later
/// colon-bearing or standard colonless field proves the body is SSE. An SSE
/// field name (`data`/`event`/`id`/`retry`, or empty for a `:comment`) is pure
/// ASCII, so every scanned field-name prefix must be ASCII too. The SSE spec
/// ignores unknown field names, so legitimate providers may also open streams
/// with extension/heartbeat lines like `ping: 1`.
/// Leading bytes that are binary (gzip magic, control bytes, or a HIGH-BIT
/// non-ASCII byte before the first `:`) — and not opening a JSON object/array —
/// can never yield a governable SSE event. A high-bit byte before the colon is
/// REQUIRED to opaque-classify (not
/// fall through as "text"): otherwise a `Content-Encoding`-stripped compressed
/// stream whose first bytes happen to carry a `:` before any newline would
/// pass uninspected in enforce. (Accepted consequence: colon-containing ASCII
/// plaintext under an SSE label is parsed as SSE — no `data:` frames, forwarded
/// — the pre-round-12 behavior for that shape; fail-closed opaque treatment is
/// reserved for binary/non-ASCII starts.)
fn sniff_stream_shape(buf: &[u8]) -> StreamSniff {
    sniff_stream_shape_from(buf, SniffProgress::Start).0
}

/// Where [`sniff_stream_shape_from`] stopped in a buffer that may still grow.
///
/// Every byte before the recorded offsets was already classified, and the
/// decision there depended only on bytes already present, so resuming yields
/// exactly the verdict of a fresh scan while each byte of an inconclusive
/// prefix is examined a bounded number of times instead of once per chunk.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum SniffProgress {
    /// Nothing decided yet: the buffer is still (a prefix of) the UTF-8 BOM.
    #[default]
    Start,
    /// Past the optional BOM; `[.. scanned)` is leading whitespace.
    Leading { scanned: usize },
    /// Inside a line that started at `line_start`; `[line_start .. cursor)` is
    /// printable field-name text without a `:` separator.
    Line { line_start: usize, cursor: usize },
    /// After a colonless line, skipping line terminators from `cursor`.
    Between { cursor: usize },
}

/// Resumable form of [`sniff_stream_shape`] over a buffer that only grows by
/// appending. Returns the verdict and, for [`StreamSniff::Inconclusive`], the
/// progress to resume from on the next call.
fn sniff_stream_shape_from(buf: &[u8], progress: SniffProgress) -> (StreamSniff, SniffProgress) {
    const BOM: &[u8] = b"\xEF\xBB\xBF";
    let mut progress = progress;
    loop {
        progress = match progress {
            SniffProgress::Start => {
                // The buffer so far is a (possibly empty) prefix of the BOM: wait.
                if BOM.starts_with(buf) {
                    return (StreamSniff::Inconclusive, SniffProgress::Start);
                }
                let body_start = if buf.starts_with(BOM) { BOM.len() } else { 0 };
                SniffProgress::Leading {
                    scanned: body_start,
                }
            }
            SniffProgress::Leading { scanned } => {
                let Some(offset) = buf
                    .get(scanned..)
                    .and_then(|rest| rest.iter().position(|b| !b.is_ascii_whitespace()))
                else {
                    return (
                        StreamSniff::Inconclusive,
                        SniffProgress::Leading {
                            scanned: buf.len().max(scanned),
                        },
                    );
                };
                let start = scanned + offset;
                if matches!(buf[start], b'{' | b'[') {
                    return (StreamSniff::Json, SniffProgress::Start);
                }
                SniffProgress::Line {
                    line_start: start,
                    cursor: start,
                }
            }
            SniffProgress::Line {
                line_start,
                mut cursor,
            } => {
                while cursor < buf.len() {
                    match buf[cursor] {
                        // A field separator before the line ends proves SSE
                        // framing, including extension fields and comment lines.
                        b':' => return (StreamSniff::Sse, SniffProgress::Start),
                        b'\r' | b'\n' => break,
                        // Control/binary or high-bit bytes cannot be an ASCII
                        // field name. `\t` (0x09) remains accepted for parity
                        // with the existing conservative shape detector.
                        0x00..=0x08 | 0x0B..=0x1F | 0x7F..=0xFF => {
                            return (StreamSniff::Opaque, SniffProgress::Start);
                        }
                        _ => cursor += 1,
                    }
                }
                if cursor >= buf.len() {
                    // Still inside a printable line with no separator. It may
                    // be an unknown colonless prelude followed by an SSE field
                    // in a later chunk, so keep holding until more bytes arrive.
                    return (
                        StreamSniff::Inconclusive,
                        SniffProgress::Line { line_start, cursor },
                    );
                }
                let field = &buf[line_start..cursor];
                if matches!(field, b"data" | b"event" | b"id" | b"retry") {
                    return (StreamSniff::Sse, SniffProgress::Start);
                }
                // Unknown colonless fields do not alone distinguish SSE from
                // arbitrary text. Skip the terminators and look for a later
                // field that supplies positive evidence.
                SniffProgress::Between { cursor }
            }
            SniffProgress::Between { mut cursor } => {
                while cursor < buf.len() && matches!(buf[cursor], b'\r' | b'\n') {
                    cursor += 1;
                }
                if cursor >= buf.len() {
                    // Only colonless extension/blank lines have arrived so far.
                    // A later chunk can still provide an SSE field; the
                    // retained-body cap bounds the wait.
                    return (StreamSniff::Inconclusive, SniffProgress::Between { cursor });
                }
                if matches!(buf[cursor], b'{' | b'[') {
                    return (StreamSniff::Opaque, SniffProgress::Start);
                }
                SniffProgress::Line {
                    line_start: cursor,
                    cursor,
                }
            }
        };
    }
}

/// Per-response streaming inspector. Holds tool-call SSE frames until the call
/// is complete and cleared by policy/approval, then releases them — or cuts the
/// stream with an SSE error event, never leaking the held frames.
struct ToolCallStreamInspector {
    engine: Arc<GovernorEngine>,
    corr: CorrelationMeta,
    plugin_http_call_ns: Arc<AtomicU64>,
    /// Shared only with this plugin instance's terminal-hook entry. Written at
    /// completed policy-batch boundaries, never on the per-chunk path.
    stream_metadata: Option<StreamMetadataSlot>,
    /// Raw bytes received but not yet a complete SSE event.
    carry: Vec<u8>,
    /// Raw bytes of held (un-released) events, in arrival order. Contains the
    /// pending batch's tool-call frames AND every event received after the
    /// batch opened (content frames of other choices, keepalives, comments):
    /// releasing only tool frames would reorder an allowed multi-choice
    /// stream, and forwarding non-tool events live would leak content that
    /// arrived after a subsequently-denied tool call.
    held: Vec<u8>,
    accumulator: StreamingToolCallAccumulator,
    saw_tool_calls: bool,
    /// Choice indices that reported a non-null `finish_reason` while holding
    /// tool-call deltas. Only choices already present in the accumulator are
    /// tracked, so this set is bounded by the held-bytes cap.
    finished_choices: std::collections::HashSet<usize>,
    /// Set in dry-run mode when the hold cap overflowed: forward everything
    /// uninspected instead of disrupting traffic.
    bypassed: bool,
    terminated: bool,
    /// Sniffed body shape (see [`StreamBodyShape`]).
    shape: StreamBodyShape,
    /// Resume point of the shape sniff while `shape` is still `Unknown`, so an
    /// inconclusive prefix is not rescanned from byte zero on every chunk.
    sniff_progress: SniffProgress,
    /// Resume point of the event-boundary scan inside `carry`, so a long
    /// partial event is not rescanned from byte zero on every chunk.
    event_scan_from: usize,
    /// Whether the bytes the client already received end mid-line, as a chain
    /// reports when a later inspector follows. This inspector's own releases
    /// are whole events, so they never leave a line open.
    client_line_open: bool,
    /// Whether a later chained inspector still sees this inspector's output.
    /// A cut's payload then goes to the client around that inspector, so it
    /// must not carry the bytes this call already cleared.
    feeds_inspector: bool,
    /// A cut deferred behind the bytes the same call cleared, for the chain to
    /// emit once every later inspector has passed them: the deny event, or
    /// `None` without one. Set only while `feeds_inspector`.
    deferred_cut: Option<Option<Bytes>>,
}

impl ToolCallStreamInspector {
    fn new(
        engine: Arc<GovernorEngine>,
        corr: CorrelationMeta,
        plugin_http_call_ns: Arc<AtomicU64>,
        stream_metadata: Option<StreamMetadataSlot>,
    ) -> Self {
        Self {
            engine,
            corr,
            plugin_http_call_ns,
            stream_metadata,
            carry: Vec::new(),
            held: Vec::new(),
            accumulator: StreamingToolCallAccumulator::default(),
            saw_tool_calls: false,
            finished_choices: std::collections::HashSet::new(),
            bypassed: false,
            terminated: false,
            shape: StreamBodyShape::Unknown,
            sniff_progress: SniffProgress::Start,
            event_scan_from: 0,
            client_line_open: false,
            feeds_inspector: false,
            deferred_cut: None,
        }
    }

    /// Record which choices this frame finishes. Only choices that actually
    /// hold tool-call deltas are tracked — a hostile stream of synthetic
    /// finish frames for unrelated choice indices cannot grow the set.
    fn record_finished_choices(&mut self, frame: &Value) {
        collect_finished_choices(frame, &self.accumulator, &mut self.finished_choices);
    }

    /// Whether the accumulated batch is complete: every choice that produced
    /// tool-call deltas has reported a `finish_reason`. With `n > 1` streamed
    /// choices, finalizing on the FIRST finish would drop (and leave
    /// ungoverned) tool-call deltas another choice streams afterwards.
    fn batch_complete(&self) -> bool {
        self.saw_tool_calls && self.accumulator.choices_finished(&self.finished_choices)
    }

    /// Reset per-batch state after a release so any later tool-call deltas
    /// form a new, independently governed batch instead of vanishing.
    fn reset_batch(&mut self) {
        self.accumulator = StreamingToolCallAccumulator::default();
        self.finished_choices.clear();
        self.saw_tool_calls = false;
    }

    fn record_frame_context(&mut self, frame: &Value) {
        if self.corr.model.is_none()
            && let Some(model) = stream_frame_model(frame)
        {
            self.corr.model = Some(model.to_string());
        }
        if self.corr.provider.is_none()
            && let Some(provider) = stream_frame_provider(frame)
        {
            self.corr.provider = Some(provider);
        }
    }

    fn record_metadata(&self, batch: &BatchDecision) {
        let Some(slot) = &self.stream_metadata else {
            return;
        };
        match slot.lock() {
            Ok(mut metadata) => {
                AiToolGovernor::write_metadata_into(&self.engine, &mut metadata, batch);
            }
            Err(poisoned) => {
                let mut metadata = poisoned.into_inner();
                AiToolGovernor::write_metadata_into(&self.engine, &mut metadata, batch);
            }
        }
    }

    fn record_uninspectable_metadata(&self) {
        let Some(slot) = &self.stream_metadata else {
            return;
        };
        match slot.lock() {
            Ok(mut metadata) => {
                AiToolGovernor::write_uninspectable_metadata_into(&self.engine, &mut metadata);
            }
            Err(poisoned) => {
                let mut metadata = poisoned.into_inner();
                AiToolGovernor::write_uninspectable_metadata_into(&self.engine, &mut metadata);
            }
        }
    }

    fn record_ambiguity_observation(&self) {
        let Some(slot) = &self.stream_metadata else {
            return;
        };
        match slot.lock() {
            Ok(mut metadata) => {
                AiToolGovernor::write_ambiguity_observation_into(&self.engine, &mut metadata);
            }
            Err(poisoned) => {
                let mut metadata = poisoned.into_inner();
                AiToolGovernor::write_ambiguity_observation_into(&self.engine, &mut metadata);
            }
        }
    }

    /// Stream-side mirror of
    /// [`AiToolGovernor::write_unrecognized_shape_observation_into`].
    fn record_unrecognized_shape_observation(&self) {
        let Some(slot) = &self.stream_metadata else {
            return;
        };
        match slot.lock() {
            Ok(mut metadata) => {
                AiToolGovernor::write_unrecognized_shape_observation_into(
                    &self.engine,
                    &mut metadata,
                );
            }
            Err(poisoned) => {
                let mut metadata = poisoned.into_inner();
                AiToolGovernor::write_unrecognized_shape_observation_into(
                    &self.engine,
                    &mut metadata,
                );
            }
        }
    }

    /// Evaluate the accumulated tool calls at a completion boundary. On
    /// release, appends the held raw bytes to `out` and resets batch state.
    async fn finalize(&mut self, out: &mut Vec<u8>) -> Finalize {
        if !self.saw_tool_calls {
            return Finalize::Released;
        }
        // Any accumulated tool call that cannot be policy-checked — no
        // `function.name`, non-string `function.arguments`, malformed container,
        // ambiguous identity, or duplicate-member arguments — makes the whole
        // batch ungovernable: a governable named call in the same SSE batch
        // could otherwise carry an unchecked sibling to the client. Enforce mode
        // fails closed (cut the stream); dry-run releases the held frames
        // unchanged so observation never disrupts traffic. A single
        // `finalize_checked` pass both screens and builds so arguments are not
        // scanned twice. Duplicate-key argument ambiguity records a dry-run
        // observation; other ungovernable causes keep their prior forward-only
        // dry-run posture.
        let calls = match self.accumulator.finalize_checked() {
            Err(CheckedFinalizeError::AmbiguousArguments) => {
                if self.engine.mode == Mode::Enforce {
                    self.record_uninspectable_metadata();
                    self.held.clear();
                    return Finalize::Blocked;
                }
                self.record_ambiguity_observation();
                out.extend_from_slice(&self.held);
                self.held.clear();
                self.reset_batch();
                return Finalize::Released;
            }
            Err(CheckedFinalizeError::Ungovernable) => {
                if self.engine.mode == Mode::Enforce {
                    self.record_uninspectable_metadata();
                    self.held.clear();
                    return Finalize::Blocked;
                }
                out.extend_from_slice(&self.held);
                self.held.clear();
                self.reset_batch();
                return Finalize::Released;
            }
            Ok(calls) => calls,
        };
        if calls.is_empty() {
            // Saw a tool-call array but no governable calls (e.g. an empty
            // array): nothing to check, release the held frames unchanged.
            out.extend_from_slice(&self.held);
            self.held.clear();
            self.reset_batch();
            return Finalize::Released;
        }
        let batch = self
            .engine
            .govern_calls(&self.corr, &calls, &self.plugin_http_call_ns, true)
            .await;
        self.record_metadata(&batch);

        if batch.enforce_blocks {
            warn_sampled!(
                target: "ai_tool_governor",
                decision = batch.overall_label,
                risk = batch.max_risk.as_str(),
                "streaming tool call blocked; cutting stream: {}",
                batch.deny_reason.as_deref().unwrap_or("blocked")
            );
            self.held.clear();
            Finalize::Blocked
        } else {
            out.extend_from_slice(&self.held);
            self.held.clear();
            self.reset_batch();
            Finalize::Released
        }
    }

    /// End inspection without governing or releasing what is still held,
    /// because the stream ends with another inspector's cut.
    fn drop_ungoverned(&mut self) {
        self.terminated = true;
        self.held.clear();
        self.carry.clear();
        self.event_scan_from = 0;
        self.reset_batch();
    }

    /// Build the terminal action after `out`, the bytes this call already
    /// cleared, so clean content released in the same chunk is not lost. They
    /// lead the payload when this is the only or last stream inspector. When a
    /// later chained inspector still sees this output, they are forwarded and
    /// the cut is deferred, so the chain emits the deny event only after that
    /// inspector has passed them. Allocates only here, on a cut.
    fn terminate(&mut self, mut out: Vec<u8>) -> ResponseStreamAction {
        self.terminated = true;
        let event = self.engine.response.streaming_deny_event.then(|| {
            encode_sse_error_event(
                "ai_tool_governor_tool_blocked",
                "Tool call blocked by ai_tool_governor policy.",
            )
        });
        if self.feeds_inspector && !out.is_empty() {
            self.deferred_cut = Some(event);
            return ResponseStreamAction::Forward(Bytes::from(out));
        }
        if let Some(event) = event {
            let client_line_open = match out.last() {
                Some(&last) => !matches!(last, b'\n' | b'\r'),
                None => self.client_line_open,
            };
            out.extend_from_slice(&sse_event_on_fresh_line(event, client_line_open));
        }
        if out.is_empty() {
            ResponseStreamAction::Terminate(None)
        } else {
            ResponseStreamAction::Terminate(Some(Bytes::from(out)))
        }
    }

    /// A stream held in full (JSON-shaped, opaque, or shape not yet resolved):
    /// hold the accumulating body (never forward a prefix — releasing bytes
    /// before the body can be classified/parsed would leak a denied call),
    /// bounded by the same hold cap as the SSE path.
    fn hold_entire_body(&mut self) -> ResponseStreamAction {
        if self.carry.len() > MAX_STREAM_HOLD_BYTES {
            warn_sampled!(
                target: "ai_tool_governor",
                held_bytes = self.carry.len(),
                mode = self.engine.mode.as_str(),
                "held stream exceeded cap"
            );
            if self.engine.mode == Mode::Enforce {
                self.record_uninspectable_metadata();
                self.carry.clear();
                return self.terminate(Vec::new());
            }
            self.bypassed = true;
            return ResponseStreamAction::Forward(Bytes::from(std::mem::take(&mut self.carry)));
        }
        ResponseStreamAction::Forward(Bytes::new())
    }

    /// Apply the retained-byte cap without parsing the bytes that crossed it.
    /// In enforce mode none of the over-cap event/carry is released; in dry-run
    /// all retained bytes are forwarded unchanged and later chunks bypass
    /// inspection so observation never disrupts traffic.
    fn handle_hold_overflow(&mut self, mut out: Vec<u8>) -> ResponseStreamAction {
        warn_sampled!(
            target: "ai_tool_governor",
            held_bytes = self.held.len(),
            carry_bytes = self.carry.len(),
            mode = self.engine.mode.as_str(),
            "streaming tool-call hold exceeded cap"
        );
        if self.engine.mode == Mode::Enforce {
            self.record_uninspectable_metadata();
            self.held.clear();
            self.carry.clear();
            return self.terminate(out);
        }
        out.append(&mut self.held);
        out.append(&mut self.carry);
        self.event_scan_from = 0;
        self.reset_batch();
        self.bypassed = true;
        ResponseStreamAction::Forward(Bytes::from(out))
    }

    /// A held JSON body with duplicate object member names: enforce cuts the
    /// stream before any held byte is released, dry-run records the finding and
    /// forwards it unchanged.
    fn release_or_cut_ambiguous_json(&mut self, body: Vec<u8>) -> ResponseStreamAction {
        if self.engine.mode == Mode::Enforce {
            self.record_uninspectable_metadata();
            warn_sampled!(
                target: "ai_tool_governor",
                "JSON-shaped stream contains duplicate JSON object member names; cutting stream"
            );
            return self.terminate(Vec::new());
        }
        self.record_ambiguity_observation();
        ResponseStreamAction::Forward(Bytes::from(body))
    }

    /// Govern a fully-held JSON-shaped stream at end-of-stream, mirroring the
    /// buffered JSON path: extract the tool calls of the one document, of each
    /// record of a JSON record stream, or of each frame of a JSON array of
    /// frames, fail closed on ungovernable entries and blocked calls (redaction
    /// is impossible on a stream), and release the body bytes unchanged when
    /// policy clears them. A malformed JSON-shaped body holding no JSON record
    /// is released, mirroring the buffered path's treatment of it within the
    /// size cap.
    async fn finalize_json_body(&mut self) -> ResponseStreamAction {
        let body = std::mem::take(&mut self.carry);
        // An UNPARSEABLE JSON-shaped body is released (documented above); an
        // AMBIGUOUS one is not. It parses — a denied `tool_calls[]` can be
        // hiding behind a duplicate member whose last-wins collapse this
        // gateway would clear but the client's parser would not read
        // (advisory `GHSA-c78j-5w9p-cpq6`). Enforce cuts the stream before any
        // held byte is released; dry-run forwards unchanged.
        if json_dup_keys::slice_ambiguity(strip_json_bom(&body)).is_some() {
            return self.release_or_cut_ambiguous_json(body);
        }
        let extracted = match serde_json::from_slice::<Value>(strip_json_bom(&body)) {
            Ok(json) => match document_stream_frames(&json) {
                Some(frames) => extract_record_tool_calls(frames),
                None => BufferedSseExtract::from_document(&json),
            },
            // Well-formed JSON the parser cannot materialize (nesting past its
            // recursion limit) was never inspected.
            Err(_) if is_well_formed_json(&body) => {
                if self.engine.mode == Mode::Enforce {
                    self.record_uninspectable_metadata();
                    warn_sampled!(
                        target: "ai_tool_governor",
                        "JSON-shaped stream exceeds the inspection parser's limits; cutting stream"
                    );
                    return self.terminate(Vec::new());
                }
                return ResponseStreamAction::Forward(Bytes::from(body));
            }
            // Not one document: a stream of JSON records, or malformed bytes.
            // The latter carry no governable call and keep the forward posture.
            Err(_) => {
                let Some(parsed) = parse_json_records(&body, false) else {
                    return ResponseStreamAction::Forward(Bytes::from(body));
                };
                if parsed.ambiguous {
                    return self.release_or_cut_ambiguous_json(body);
                }
                if !parsed.complete {
                    if self.engine.mode == Mode::Enforce {
                        self.record_uninspectable_metadata();
                        warn_sampled!(
                            target: "ai_tool_governor",
                            "stream of JSON records cannot be read in full; cutting stream"
                        );
                        return self.terminate(Vec::new());
                    }
                    return ResponseStreamAction::Forward(Bytes::from(body));
                }
                extract_record_tool_calls(&parsed.records)
            }
        };
        if extracted.ungovernable {
            if self.engine.mode == Mode::Enforce {
                self.record_uninspectable_metadata();
                warn_sampled!(
                    target: "ai_tool_governor",
                    "JSON-shaped stream contains an ungovernable tool call; cutting stream"
                );
                return self.terminate(Vec::new());
            }
            if extracted.ambiguous {
                self.record_ambiguity_observation();
            }
            return ResponseStreamAction::Forward(Bytes::from(body));
        }
        // A held JSON-shaped stream that carries a live tool-call marker but
        // yielded no extractable call was never proven call-free. Record the
        // sanitized observation in BOTH postures, then cut in enforce (default
        // `unknown_shape_action: deny`) or release under the documented
        // `allow` opt-out.
        if extracted.unreadable_shape {
            self.record_unrecognized_shape_observation();
            if self.engine.unknown_shape_action == UnknownShapeAction::Deny
                && self.engine.mode == Mode::Enforce
            {
                self.record_uninspectable_metadata();
                warn_sampled!(
                    target: "ai_tool_governor",
                    "JSON-shaped stream carries a tool-call shape this plugin cannot read; cutting stream"
                );
                return self.terminate(Vec::new());
            }
            // The opt-out (or dry-run) forwards the unread location only; any
            // readable call beside it is still governed below.
        }
        let calls = extracted.calls;
        if calls.is_empty() {
            return ResponseStreamAction::Forward(Bytes::from(body));
        }
        // Same fill-if-absent correlation the SSE frame path uses, sourced
        // from the JSON body itself.
        if self.corr.model.is_none() {
            self.corr.model = extracted.model;
        }
        if self.corr.provider.is_none() {
            self.corr.provider = extracted.provider;
        }
        let batch = self
            .engine
            .govern_calls(&self.corr, &calls, &self.plugin_http_call_ns, true)
            .await;
        self.record_metadata(&batch);
        if batch.enforce_blocks {
            warn_sampled!(
                target: "ai_tool_governor",
                decision = batch.overall_label,
                "JSON-shaped stream tool call blocked; cutting stream: {}",
                batch.deny_reason.as_deref().unwrap_or("blocked")
            );
            return self.terminate(Vec::new());
        }
        ResponseStreamAction::Forward(Bytes::from(body))
    }
}

#[async_trait]
impl ResponseStreamInspector for ToolCallStreamInspector {
    async fn on_chunk(&mut self, chunk: &Bytes) -> ResponseStreamAction {
        if self.terminated {
            return ResponseStreamAction::Forward(Bytes::new());
        }
        if self.bypassed {
            return ResponseStreamAction::Forward(chunk.clone());
        }
        self.carry.extend_from_slice(chunk);
        // Sniff the body shape once, from the leading bytes: a JSON-shaped
        // stream (mislabeled Chat Completions JSON under an SSE label) must
        // not be forwarded as ordinary non-SSE trailing data — hold it and
        // govern at end-of-stream like a buffered JSON body — and an OPAQUE
        // stream (neither SSE- nor JSON-shaped, e.g. compressed bytes) must
        // not ride the SSE path where every "event" classifies as NoData and
        // forwards uninspected.
        if self.shape == StreamBodyShape::Unknown {
            let (sniff, progress) = sniff_stream_shape_from(&self.carry, self.sniff_progress);
            self.sniff_progress = progress;
            self.shape = match sniff {
                StreamSniff::Json => StreamBodyShape::Json,
                StreamSniff::Sse => StreamBodyShape::Sse,
                StreamSniff::Opaque => StreamBodyShape::Opaque,
                StreamSniff::Inconclusive => StreamBodyShape::Unknown,
            };
        }
        match self.shape {
            // Hold-in-full shapes. An unresolved shape holds too — never
            // forward bytes whose shape is unknown — bounded by the same cap.
            StreamBodyShape::Json | StreamBodyShape::Opaque | StreamBodyShape::Unknown => {
                return self.hold_entire_body();
            }
            StreamBodyShape::Sse => {}
        }
        let mut out: Vec<u8> = Vec::new();

        // Complete events are read in place from `carry[consumed..]` and the
        // consumed prefix is drained once after the loop, so a chunk carrying
        // N events of total size S costs O(S) byte moves, not O(N·S). Positions
        // (`end`, `event_scan_from`) are relative to `carry[consumed..]`, which
        // becomes the start of `carry` after that drain.
        let mut consumed = 0usize;
        loop {
            let (found, resume) =
                next_event_end_from(&self.carry[consumed..], self.event_scan_from);
            let Some(end) = found else {
                self.event_scan_from = resume;
                break;
            };
            // The bytes after `end` have not been scanned yet.
            self.event_scan_from = 0;
            // Enforce the retained-byte bound BEFORE copying and classifying
            // the event. Otherwise one complete >4 MiB `data:` frame is copied
            // and JSON-parsed before the cap below runs (and a non-JSON event
            // can be forwarded without ever tripping that retained-byte check).
            if self.held.len().saturating_add(end) > MAX_STREAM_HOLD_BYTES {
                // The overflow path releases or clears `carry` as a whole, so
                // it must not still hold the events this call already handled.
                self.carry.drain(..consumed);
                return self.handle_hold_overflow(out);
            }
            let event: Vec<u8> = self.carry[consumed..consumed + end].to_vec();
            consumed += end;
            match classify_event(&event) {
                SseEvent::Frame(frame) => {
                    self.record_frame_context(&frame);
                    let consumed = frame_has_tool_calls(&frame);
                    if consumed {
                        self.saw_tool_calls = true;
                        self.accumulator.push_frame(&frame);
                    }
                    // A consumed frame can still carry a second marker in a
                    // location its accumulator did not read.
                    let carries_unread_marker = if consumed {
                        frame_carries_unclaimed_tool_call_marker(&frame)
                    } else {
                        body_carries_tool_call_marker(&frame)
                    };
                    if carries_unread_marker {
                        // The frame carries a live tool-call marker that none
                        // of the provider accumulators claimed: a shape this
                        // plugin cannot read, so forwarding it would deliver
                        // an ungoverned call. Same posture as the ambiguous
                        // frame — record, then cut in enforce (default
                        // `unknown_shape_action: deny`) before any held byte
                        // is released; release under the documented opt-out
                        // or in dry-run.
                        self.record_unrecognized_shape_observation();
                        if self.engine.unknown_shape_action == UnknownShapeAction::Deny
                            && self.engine.mode == Mode::Enforce
                        {
                            self.record_uninspectable_metadata();
                            warn_sampled!(
                                target: "ai_tool_governor",
                                "SSE frame carries a tool-call shape this plugin cannot read; cutting stream"
                            );
                            self.held.clear();
                            return self.terminate(out);
                        }
                    }
                    // Once a governed batch is pending, hold EVERY subsequent
                    // event (not just tool-call frames) in arrival order: with
                    // multi-choice streams another choice can emit content
                    // frames before the tool-call choice's finish frame, and
                    // forwarding those live would deliver an allowed stream out
                    // of order — or leak post-tool-call content ahead of the
                    // terminal error on a deny. Release restores the original
                    // order; deny drops everything held. The added latency for
                    // the rare multi-choice-with-tools case is the accepted
                    // cost of ordering correctness and no-leak.
                    let batch_pending = self.saw_tool_calls;
                    if batch_pending {
                        self.held.extend_from_slice(&event);
                    }
                    self.accumulator.note_call_end(&frame);
                    self.record_finished_choices(&frame);
                    // Evaluate once every choice holding tool calls has
                    // finished, then release the held frames (this event
                    // included, in order). Later tool-call deltas start a new
                    // batch governed at its own completion boundary.
                    if self.batch_complete()
                        && let Finalize::Blocked = self.finalize(&mut out).await
                    {
                        return self.terminate(out);
                    }
                    if !batch_pending {
                        out.extend_from_slice(&event);
                    }
                }
                SseEvent::Done => {
                    if let Finalize::Blocked = self.finalize(&mut out).await {
                        return self.terminate(out);
                    }
                    out.extend_from_slice(&event);
                }
                SseEvent::Ambiguous => {
                    // The frame parses but its objects carry duplicate member
                    // names, so no tool-call extraction from it can be trusted:
                    // a `tool_calls` delta the client's parser reads may not be
                    // the one this gateway would evaluate. Cut the stream in
                    // enforce mode BEFORE any held bytes are released; dry-run
                    // records a sanitized observation and forwards, holding only
                    // to preserve arrival order behind a pending batch.
                    if self.engine.mode == Mode::Enforce {
                        self.record_uninspectable_metadata();
                        warn_sampled!(
                            target: "ai_tool_governor",
                            "SSE data payload contains duplicate JSON object member names; cutting stream"
                        );
                        self.held.clear();
                        return self.terminate(out);
                    }
                    self.record_ambiguity_observation();
                    if self.saw_tool_calls {
                        self.held.extend_from_slice(&event);
                    } else {
                        out.extend_from_slice(&event);
                    }
                }
                SseEvent::Uninspectable => {
                    // Invalid UTF-8 or unmaterializable JSON: a client may
                    // still read a tool call out of it, so enforce cuts before
                    // releasing the event or anything held behind it.
                    if self.engine.mode == Mode::Enforce {
                        self.record_uninspectable_metadata();
                        warn_sampled!(
                            target: "ai_tool_governor",
                            "SSE event cannot be inspected (invalid UTF-8 or parser limits); cutting stream"
                        );
                        self.held.clear();
                        return self.terminate(out);
                    }
                    if self.saw_tool_calls {
                        self.held.extend_from_slice(&event);
                    } else {
                        out.extend_from_slice(&event);
                    }
                }
                SseEvent::OtherData | SseEvent::NoData => {
                    if self.saw_tool_calls {
                        // A governed batch is pending: hold to preserve
                        // arrival order (and never leak past a deny).
                        self.held.extend_from_slice(&event);
                    } else {
                        // Comments, keepalives, non-JSON data: forward live.
                        out.extend_from_slice(&event);
                    }
                }
            }
        }
        self.carry.drain(..consumed);

        // Cap retained bytes (held tool-call frames + partial-event carry): an
        // upstream streaming never-finishing tool-call deltas (or an
        // event-terminator-free byte stream) must not grow gateway memory
        // unboundedly. Enforce mode fails closed; dry-run releases everything
        // uninspected rather than disrupting traffic.
        if self.held.len().saturating_add(self.carry.len()) > MAX_STREAM_HOLD_BYTES {
            return self.handle_hold_overflow(out);
        }

        ResponseStreamAction::Forward(Bytes::from(out))
    }

    async fn on_end(&mut self) -> ResponseStreamAction {
        if self.terminated || self.bypassed {
            return ResponseStreamAction::Forward(Bytes::new());
        }
        match self.shape {
            StreamBodyShape::Json => return self.finalize_json_body().await,
            StreamBodyShape::Opaque => {
                // Neither SSE- nor JSON-shaped (e.g. a compressed body whose
                // `Content-Encoding` a transform stripped): nothing could be
                // inspected, so a denied tool call may be hiding inside.
                // Enforce fails closed; dry-run releases the held bytes
                // unchanged.
                if self.engine.mode == Mode::Enforce {
                    self.record_uninspectable_metadata();
                    warn_sampled!(
                        target: "ai_tool_governor",
                        held_bytes = self.carry.len(),
                        "opaque stream under governance cannot be inspected; cutting stream"
                    );
                    self.carry.clear();
                    return self.terminate(Vec::new());
                }
                return ResponseStreamAction::Forward(Bytes::from(std::mem::take(&mut self.carry)));
            }
            // An Unknown shape at end-of-stream is bytes that never resolved
            // before EOF. Two cases, resolved conservatively here:
            // - Valid UTF-8 (whitespace, a bare BOM, or a colon-less
            //   printable first-line fragment — no `:` and no line
            //   terminator, so provably no `data:` line and no governable
            //   call inside): the SSE flush below forwards it unchanged.
            // - NOT valid UTF-8 (e.g. high-bit binary with no colon, line
            //   terminator, or control byte before EOF): never classifiable
            //   as SSE or JSON. Flushing it through the SSE path would
            //   classify it `NoData` and forward it even in enforce mode, so
            //   apply Opaque semantics instead — cut in enforce, release
            //   unchanged in dry-run.
            StreamBodyShape::Unknown => {
                if std::str::from_utf8(&self.carry).is_err() {
                    if self.engine.mode == Mode::Enforce {
                        self.record_uninspectable_metadata();
                        warn_sampled!(
                            target: "ai_tool_governor",
                            held_bytes = self.carry.len(),
                            "unclassifiable non-UTF-8 stream under governance cannot be inspected; cutting stream"
                        );
                        self.carry.clear();
                        return self.terminate(Vec::new());
                    }
                    return ResponseStreamAction::Forward(Bytes::from(std::mem::take(
                        &mut self.carry,
                    )));
                }
            }
            StreamBodyShape::Sse => {}
        }
        let mut out: Vec<u8> = Vec::new();
        let mut trailing: Vec<u8> = Vec::new();

        // Flush a trailing partial/complete event, if any.
        if !self.carry.is_empty() {
            let event = std::mem::take(&mut self.carry);
            match classify_event(&event) {
                SseEvent::Frame(frame) if frame_has_tool_calls(&frame) => {
                    self.record_frame_context(&frame);
                    self.saw_tool_calls = true;
                    self.accumulator.push_frame(&frame);
                    if frame_carries_unclaimed_tool_call_marker(&frame) {
                        self.record_unrecognized_shape_observation();
                        if self.engine.unknown_shape_action == UnknownShapeAction::Deny
                            && self.engine.mode == Mode::Enforce
                        {
                            self.record_uninspectable_metadata();
                            warn_sampled!(
                                target: "ai_tool_governor",
                                "trailing SSE frame carries a tool-call shape this plugin cannot read; cutting stream"
                            );
                            self.held.clear();
                            return self.terminate(Vec::new());
                        }
                    }
                    self.held.extend_from_slice(&event);
                }
                // Trailing mirror of the mid-stream unreadable-shape cut: a
                // tool-call marker no accumulator claimed must not be flushed
                // to the client in enforce mode.
                SseEvent::Frame(frame)
                    if body_carries_tool_call_marker(&frame)
                        && self.engine.unknown_shape_action == UnknownShapeAction::Deny
                        && self.engine.mode == Mode::Enforce =>
                {
                    self.record_unrecognized_shape_observation();
                    self.record_uninspectable_metadata();
                    warn_sampled!(
                        target: "ai_tool_governor",
                        "trailing SSE frame carries a tool-call shape this plugin cannot read; cutting stream"
                    );
                    self.held.clear();
                    return self.terminate(Vec::new());
                }
                SseEvent::Frame(frame) if body_carries_tool_call_marker(&frame) => {
                    self.record_unrecognized_shape_observation();
                    trailing = event;
                }
                // Same posture as the mid-stream ambiguous frame: an
                // uninspectable trailing event must not be flushed to the
                // client in enforce mode alongside a released batch. Dry-run
                // records the observation and still forwards the trailing bytes.
                SseEvent::Ambiguous if self.engine.mode == Mode::Enforce => {
                    self.record_uninspectable_metadata();
                    warn_sampled!(
                        target: "ai_tool_governor",
                        "trailing SSE data payload contains duplicate JSON object member names; cutting stream"
                    );
                    self.held.clear();
                    return self.terminate(Vec::new());
                }
                SseEvent::Ambiguous => {
                    self.record_ambiguity_observation();
                    trailing = event;
                }
                SseEvent::Uninspectable if self.engine.mode == Mode::Enforce => {
                    self.record_uninspectable_metadata();
                    warn_sampled!(
                        target: "ai_tool_governor",
                        "trailing SSE event cannot be inspected (invalid UTF-8 or parser limits); cutting stream"
                    );
                    self.held.clear();
                    return self.terminate(Vec::new());
                }
                _ => trailing = event,
            }
        }

        match self.finalize(&mut out).await {
            Finalize::Blocked => return self.terminate(out),
            Finalize::Released => {}
        }
        out.extend_from_slice(&trailing);
        ResponseStreamAction::Forward(Bytes::from(out))
    }

    /// An earlier chained inspector cut the stream after the bytes this one
    /// last received. A pending tool-call batch, a partial event, or a body
    /// held in full was truncated by that cut, so drop it ungoverned: no
    /// approval webhook, no decision metadata, and no held frame released.
    /// Only what this inspector already governed has left.
    async fn flush_before_cut(&mut self) -> ResponseStreamAction {
        self.drop_ungoverned();
        ResponseStreamAction::Forward(Bytes::new())
    }

    /// The stream ended with another inspector's cut: drop anything still
    /// held and any cut this inspector deferred, which that cut replaced.
    fn on_downstream_terminated(&mut self) {
        self.drop_ungoverned();
        self.deferred_cut = None;
    }

    fn set_chained_client_line_open(&mut self, open: bool) {
        self.client_line_open = open;
        self.feeds_inspector = true;
    }

    fn has_deferred_cut(&self) -> bool {
        self.deferred_cut.is_some()
    }

    fn take_deferred_cut(&mut self, client_line_open: bool) -> Option<Bytes> {
        let event = self.deferred_cut.take().flatten()?;
        Some(sse_event_on_fresh_line(event, client_line_open))
    }
}

// ---------------------------------------------------------------------------
// SSE framing helpers
// ---------------------------------------------------------------------------

/// Length of the SSE line terminator starting at `buf[i]`.
enum TermAt {
    /// `buf[i]` does not start a line terminator.
    None,
    /// A complete terminator of this byte length (`\n` or `\r` = 1, `\r\n` = 2).
    Len(usize),
    /// A `\r` as the FINAL buffer byte: it may be a lone-CR terminator or the
    /// first half of a `\r\n` straddling a chunk boundary — undecidable until
    /// the next byte arrives.
    Ambiguous,
}

fn terminator_at(buf: &[u8], i: usize) -> TermAt {
    match buf[i] {
        b'\n' => TermAt::Len(1),
        b'\r' => match buf.get(i + 1) {
            Some(b'\n') => TermAt::Len(2),
            Some(_) => TermAt::Len(1),
            None => TermAt::Ambiguous,
        },
        _ => TermAt::None,
    }
}

/// Byte index just past the end of the first complete SSE event (the first
/// blank line), or `None` if no event has fully arrived yet. The SSE spec
/// allows `\r\n`, `\r`, or `\n` as line terminators, so an event ends at any
/// TWO consecutive terminators — an LF-only scan would leave a CR-only stream
/// (`data: {...}\r\r`) as one never-complete "line" whose denied deltas flush
/// as unparsed trailing bytes. A trailing `\r` is held (return `None`) until
/// the next chunk disambiguates lone-CR from a straddled `\r\n`, so an event
/// is never split inside one terminator.
///
/// The scan starts at `from` and also returns the position to resume from once
/// more bytes are appended. The decision at every position before that resume
/// point depended only on bytes already present, so re-entering there yields
/// exactly the result of a scan from zero while each retained byte of a
/// fragmented event is examined a bounded number of times instead of once per
/// arriving chunk (linear rather than quadratic work). Callers pass `0` after
/// draining an event, since the remaining bytes were never scanned.
fn next_event_end_from(buf: &[u8], from: usize) -> (Option<usize>, usize) {
    let mut i = from.min(buf.len());
    while i < buf.len() {
        let first = match terminator_at(buf, i) {
            TermAt::None => {
                i += 1;
                continue;
            }
            TermAt::Ambiguous => return (None, i),
            TermAt::Len(len) => len,
        };
        let after_first = i + first;
        if after_first >= buf.len() {
            // Line terminator at the buffer edge: the next byte decides
            // whether a blank line follows.
            return (None, i);
        }
        match terminator_at(buf, after_first) {
            TermAt::None => i = after_first,
            TermAt::Ambiguous => return (None, i),
            TermAt::Len(second) => return (Some(after_first + second), 0),
        }
    }
    (None, i)
}

enum SseEvent {
    Frame(Value),
    Done,
    /// The `data:` payload parses as JSON but carries duplicate object member
    /// names, so the frame this gateway would evaluate is not necessarily the
    /// frame the client's parser reads (advisory `GHSA-c78j-5w9p-cpq6`). The
    /// held bytes must not be released on the strength of a governed decision
    /// taken over a last-wins collapse.
    Ambiguous,
    /// The event cannot be inspected at all: its bytes are not valid UTF-8, or
    /// its `data:` payload is well-formed JSON the parser cannot materialize.
    /// Enforce cuts before releasing it; dry-run forwards it.
    Uninspectable,
    OtherData,
    NoData,
}

/// Classify a raw SSE event by its concatenated `data:` payload.
fn classify_event(event: &[u8]) -> SseEvent {
    // A UTF-8 BOM at the very start of the body rides into the FIRST event's
    // bytes and would make its first line `\u{feff}data: ...`, which the
    // field matcher below cannot see — the first event's denied call would
    // classify as NoData and forward. `looks_like_sse` is already
    // BOM-tolerant; the parser must be too, on both the live streaming path
    // and the buffered extraction.
    let event = event
        .strip_prefix(b"\xEF\xBB\xBF".as_slice())
        .unwrap_or(event);
    // A WHATWG SSE client decodes invalid UTF-8 with replacement characters and
    // still parses the event's intact `data:` lines, so an invalid byte (even
    // in an ignored comment line) must not make the whole event look data-free.
    let Ok(text) = std::str::from_utf8(event) else {
        return SseEvent::Uninspectable;
    };
    let mut data_lines: Vec<&str> = Vec::new();
    let mut event_name = "";
    for line in sse_lines(text) {
        if let Some(rest) = line
            .strip_prefix("data: ")
            .or_else(|| line.strip_prefix("data:"))
        {
            data_lines.push(rest);
        } else if let Some(name) = line.strip_prefix("event:") {
            event_name = name.trim();
        }
    }
    if data_lines.is_empty() {
        return SseEvent::NoData;
    }
    let data = data_lines.join("\n");
    let trimmed = data.trim();
    if trimmed.is_empty() {
        return SseEvent::NoData;
    }
    if trimmed == "[DONE]" {
        return SseEvent::Done;
    }
    // Screen the concatenated `data:` payload before it becomes the frame
    // policy is evaluated against. `OtherData` (unparseable) stays a forwarding
    // outcome; ambiguity is a distinct, fail-closed one.
    if json_dup_keys::str_ambiguity(trimmed).is_some() {
        return SseEvent::Ambiguous;
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(mut value) => {
            restore_anthropic_event_type(&mut value, event_name);
            SseEvent::Frame(value)
        }
        // Well-formed JSON past the parser's limits was never inspected.
        Err(_) if is_well_formed_json(trimmed.as_bytes()) => SseEvent::Uninspectable,
        Err(_) => SseEvent::OtherData,
    }
}

/// Give `frame` the Anthropic event type that only its `event:` line names.
///
/// The protocol names the type in both places, and intermediaries differ over
/// which they preserve. Every reader of a frame goes by its `type`. A `type` the
/// frame has is kept. The client still receives the bytes of the provider.
fn restore_anthropic_event_type(frame: &mut Value, event_name: &str) {
    if !matches!(
        event_name,
        "message_start"
            | "content_block_start"
            | "content_block_delta"
            | "content_block_stop"
            | "message_delta"
            | "message_stop"
    ) {
        return;
    }
    let Some(members) = frame.as_object_mut() else {
        return;
    };
    let kind = members.entry("type").or_insert(Value::Null);
    if kind.is_null() {
        *kind = Value::from(event_name);
    }
}

/// Record the choices `frame` finishes into `finished`. Only choices that
/// actually hold tool-call deltas in `acc` are tracked — a hostile stream of
/// synthetic finish frames for unrelated choice indices cannot grow the set.
/// Shared by the live inspector and the buffered-SSE extraction so their
/// batch-boundary semantics cannot drift.
fn collect_finished_choices(
    frame: &Value,
    acc: &StreamingToolCallAccumulator,
    finished: &mut std::collections::HashSet<usize>,
) {
    if let Some(choices) = frame.get("choices").and_then(Value::as_array) {
        for (cpos, choice) in choices.iter().enumerate() {
            if choice.get("finish_reason").is_none_or(|r| r.is_null()) {
                continue;
            }
            let cidx = choice
                .get("index")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(cpos);
            if acc.has_choice(cidx) {
                finished.insert(cidx);
            }
        }
    }
    // Google streams a per-candidate `finishReason` on the terminal chunk.
    if let Some(candidates) = frame.get("candidates").and_then(Value::as_array) {
        for (cpos, candidate) in candidates.iter().enumerate() {
            let finish = candidate
                .get("finishReason")
                .or_else(|| candidate.get("finish_reason"));
            if finish.is_none_or(|reason| reason.is_null()) {
                continue;
            }
            let cidx = candidate
                .get("index")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(cpos);
            if acc.has_choice(cidx) {
                finished.insert(cidx);
            }
        }
    }
    // Anthropic and Cohere v2 accumulate every tool block under choice 0, and
    // close the message with a single terminal event: Anthropic `message_stop`
    // (or `message_delta` once `delta.stop_reason` is set), Cohere
    // `message-end`. `content_block_stop` / `tool-call-end` are deliberately
    // NOT boundaries — a later block in the same message would open a second
    // batch and, with `require_approval`, a second webhook round for one turn.
    let is_message_terminal = match frame.get("type").and_then(Value::as_str) {
        // OpenAI Responses closes the response with exactly one of these.
        // `response.output_item.done` is deliberately NOT a boundary, for the
        // same reason `content_block_stop` is not.
        Some("message_stop")
        | Some("message-end")
        | Some("response.completed")
        | Some("response.incomplete")
        | Some("response.failed") => true,
        Some("message_delta") => frame
            .get("delta")
            .and_then(|delta| delta.get("stop_reason"))
            .is_some_and(|reason| !reason.is_null()),
        _ => false,
    };
    if is_message_terminal && acc.has_choice(0) {
        finished.insert(0);
    }
}

/// The model a streaming frame reports: top-level `model` (Chat Completions,
/// Gemini, Cohere), else the `response.model` an OpenAI Responses lifecycle
/// event embeds. Shared by the live inspector and buffered-SSE extraction so
/// approval correlation is identical on both paths.
fn stream_frame_model(frame: &Value) -> Option<&str> {
    frame.get("model").and_then(Value::as_str).or_else(|| {
        responses_event_response(frame)
            .and_then(|response| response.get("model"))
            .and_then(Value::as_str)
    })
}

/// The provider a streaming frame identifies. OpenAI Responses events carry no
/// top-level provider discriminator, so a `response.*` event is OpenAI.
fn stream_frame_provider(frame: &Value) -> Option<String> {
    if frame
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|kind| kind.starts_with("response."))
    {
        return Some(
            super::utils::ai_providers::AiProvider::OpenAi
                .as_str()
                .to_string(),
        );
    }
    detect_sse_provider(frame).map(|provider| provider.as_str().to_string())
}

/// The `response` object an OpenAI Responses lifecycle event embeds.
fn responses_event_response(frame: &Value) -> Option<&Value> {
    frame
        .get("type")
        .and_then(Value::as_str)
        .filter(|kind| kind.starts_with("response."))
        .and_then(|_| frame.get("response"))
        .filter(|response| response.is_object())
}

/// The `output_index` an OpenAI Responses streaming event addresses. `None`
/// when absent or unusable — malformed rather than guessed.
fn block_output_index(frame: &Value) -> Option<usize> {
    frame
        .get("output_index")
        .and_then(Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())
}

/// The content-block / tool-event `index` an Anthropic or Cohere v2 streaming
/// frame addresses. `None` when it is absent or not a usable index — callers
/// treat that as malformed rather than guessing a slot, so two independently
/// addressed calls can never merge into one synthetic identity.
fn block_index(frame: &Value) -> Option<usize> {
    frame
        .get("index")
        .and_then(Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())
}

/// Classify a `tool_calls` container Value the ONE way this plugin decides
/// governability, shared by the buffered-JSON extractor and the SSE frame
/// paths so they cannot diverge (round 10 established the buffered posture;
/// this is the shared choke point):
///   - a JSON array is a governable container (its entries are checked);
///   - absent or explicit `null` means no tool calls;
///   - any OTHER JSON type (object, string, number, bool) is MALFORMED — an
///     unrecognized shape that could hide a call the extractor would silently
///     drop, so it is treated as ungovernable (enforce cut / dry-run release).
enum ToolCallsContainer<'a> {
    Array(&'a [Value]),
    None,
    Malformed,
}

fn classify_tool_calls_container(value: Option<&Value>) -> ToolCallsContainer<'_> {
    match value {
        Some(Value::Array(items)) => ToolCallsContainer::Array(items),
        None | Some(Value::Null) => ToolCallsContainer::None,
        Some(_) => ToolCallsContainer::Malformed,
    }
}

/// Whether a `choices[].delta` carries governed call deltas (a non-empty
/// `tool_calls` array, or a non-null legacy `function_call`) OR a MALFORMED
/// tool-call container (`tool_calls` present but not an array). A malformed
/// container must return `true` so the frame is HELD and pushed into the
/// accumulator (which flags it ungovernable): otherwise the live inspector and
/// the buffered-SSE extractor would treat it as ordinary data and forward it
/// even under enforce/default-deny — the SSE mirror of the round-10 buffered
/// non-array fix.
fn delta_has_tool_calls(delta: Option<&Value>) -> bool {
    let tool_calls = delta.and_then(|d| d.get("tool_calls"));
    match classify_tool_calls_container(tool_calls) {
        ToolCallsContainer::Array(items) => {
            if !items.is_empty() {
                return true;
            }
        }
        ToolCallsContainer::Malformed => return true,
        ToolCallsContainer::None => {}
    }
    delta
        .and_then(|d| d.get("function_call"))
        .is_some_and(|fc| !fc.is_null())
}

/// Whether a streaming frame carries governed call deltas, in ANY provider
/// shape this plugin accumulates (or a malformed container that must be held
/// and flagged ungovernable). Frames matching this are HELD until the
/// accumulated call clears policy; everything else streams live.
fn frame_has_tool_calls(frame: &Value) -> bool {
    openai_frame_has_tool_calls(frame)
        || anthropic_frame_has_tool_calls(frame)
        || cohere_frame_has_tool_calls(frame)
        || gemini_frame_has_tool_calls(frame)
        || responses_frame_has_tool_calls(frame)
}

/// The member with the input of an OpenAI Responses `output[]` item that calls a
/// tool the client runs by name: the JSON source in `arguments` of a
/// `function_call`, or the free text in `input` of a `custom_tool_call`. `None`
/// for every other item, such as the call of a tool that OpenAI runs.
fn responses_call_input_key(item: &Value) -> Option<&'static str> {
    match item.get("type").and_then(Value::as_str) {
        Some("function_call") => Some("arguments"),
        Some("custom_tool_call") => Some("input"),
        _ => None,
    }
}

/// OpenAI Responses frame: one with a call or the input of one
/// ([`responses_event_has_call`]), or a lifecycle event whose embedded
/// `response.output` is not an array, which the accumulator flags as malformed.
fn responses_frame_has_tool_calls(frame: &Value) -> bool {
    let output = frame
        .get("response")
        .and_then(|response| response.get("output"));
    responses_event_has_call(frame)
        || (is_responses_event(frame)
            && output.is_some_and(|output| !output.is_null() && !output.is_array()))
}

/// Whether a JSON value is an event of an OpenAI Responses API stream that has a
/// call ([`responses_call_input_key`]) as its item or in the output it embeds, or
/// that has the input of one.
fn responses_event_has_call(frame: &Value) -> bool {
    if !is_responses_event(frame) {
        return false;
    }
    let item = match frame.get("type").and_then(Value::as_str) {
        Some("response.output_item.added" | "response.output_item.done") => frame.get("item"),
        Some(
            "response.function_call_arguments.delta"
            | "response.function_call_arguments.done"
            | "response.custom_tool_call_input.delta"
            | "response.custom_tool_call_input.done",
        ) => return true,
        _ => None,
    };
    let output = frame
        .get("response")
        .and_then(|response| response.get("output"))
        .and_then(Value::as_array);
    item.into_iter()
        .chain(output.into_iter().flatten())
        .any(|item| responses_call_input_key(item).is_some())
}

/// The frames of a JSON document that belongs to a provider stream: those of a
/// [`stream_frame_array`], or the document itself when it is one event of a
/// Responses API stream with a call. A stream of JSON records that holds a single
/// record is such a document. Another API can name its documents like these
/// events, so the name alone does not count.
fn document_stream_frames(json: &Value) -> Option<&[Value]> {
    if responses_event_has_call(json) {
        return Some(std::slice::from_ref(json));
    }
    stream_frame_array(json)
}

/// OpenAI-family frame: modern `choices[].delta.tool_calls`, or the legacy
/// `functions`-API `choices[].delta.function_call`.
fn openai_frame_has_tool_calls(frame: &Value) -> bool {
    frame
        .get("choices")
        .and_then(Value::as_array)
        .is_some_and(|choices| {
            choices
                .iter()
                .any(|choice| delta_has_tool_calls(choice.get("delta")))
        })
}

/// The content blocks that an Anthropic `message_start` frame already carries.
/// The array is normally empty, and each block arrives as an event of its own.
fn anthropic_message_start_blocks(frame: &Value) -> &[Value] {
    frame
        .get("message")
        .and_then(|message| message.get("content"))
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Anthropic frame: a `content_block_start` or `message_start` opening a tool
/// call, or a `content_block_delta` carrying an `input_json_delta`. Text blocks
/// and `text_delta` frames are NOT held, so prose still streams live.
fn anthropic_frame_has_tool_calls(frame: &Value) -> bool {
    match frame.get("type").and_then(Value::as_str) {
        Some("message_start") => anthropic_message_start_blocks(frame)
            .iter()
            .any(|block| is_typed_tool_use(block, "tool_use")),
        Some("content_block_start") => frame
            .get("content_block")
            .is_some_and(|block| is_typed_tool_use(block, "tool_use")),
        Some("content_block_delta") => {
            frame
                .get("delta")
                .and_then(|delta| delta.get("type"))
                .and_then(Value::as_str)
                == Some("input_json_delta")
        }
        _ => false,
    }
}

/// Cohere v2 frame: a `tool-call-start` or `tool-call-delta` event.
fn cohere_frame_has_tool_calls(frame: &Value) -> bool {
    matches!(
        frame.get("type").and_then(Value::as_str),
        Some("tool-call-start") | Some("tool-call-delta")
    )
}

/// Google frame: any `candidates[].content.parts[].functionCall` part.
fn gemini_frame_has_tool_calls(frame: &Value) -> bool {
    let Some(candidates) = frame.get("candidates").and_then(Value::as_array) else {
        return false;
    };
    candidates.iter().any(|candidate| {
        candidate
            .get("content")
            .and_then(|content| content.get("parts"))
            .and_then(Value::as_array)
            .is_some_and(|parts| {
                parts
                    .iter()
                    .any(|part| gemini_function_call(part).is_some())
            })
    })
}

// ---------------------------------------------------------------------------
// Extraction helpers
// ---------------------------------------------------------------------------

/// Tool calls (plus frame-derived correlation context) extracted from a
/// fully-buffered stream: SSE, JSON records, or a JSON array of frames.
struct BufferedSseExtract {
    calls: Vec<ToolCall>,
    /// A call that cannot be policy-checked was present (missing
    /// `function.name` / non-string `function.arguments`) — the mirror of the
    /// live streaming finalizer's ungovernable state.
    ungovernable: bool,
    /// True when ungovernability came from duplicate-key ambiguity (an
    /// ambiguous `data:` frame or duplicate-member arguments string), so
    /// dry-run can record the fixed observation without treating generic
    /// ungovernable traffic the same way.
    ambiguous: bool,
    /// A frame carried a live tool-call marker no provider accumulator
    /// claimed — a tool-call shape this plugin cannot read. Distinct from
    /// `ungovernable` so the operator-tunable `unknown_shape_action` posture
    /// applies to it and only to it.
    unreadable_shape: bool,
    /// First `model` a data frame reported, mirroring the live inspector's
    /// `record_frame_context` — approval webhook/cache keys must carry the
    /// served model even when request metadata is absent.
    model: Option<String>,
    /// First provider detected from a frame's shape (same mirror).
    provider: Option<String>,
}

impl BufferedSseExtract {
    /// What one complete response document carries.
    fn from_document(json: &Value) -> Self {
        let extract = extract_response_tool_calls(json);
        Self {
            ungovernable: extract.ungovernable,
            ambiguous: extract.args_ambiguous(),
            unreadable_shape: extract.leaves_marker_unread(json),
            model: json
                .get("model")
                .and_then(Value::as_str)
                .map(str::to_string),
            provider: detect_response_provider(json).map(|p| p.as_str().to_string()),
            calls: extract.calls,
        }
    }
}

/// Per-batch accumulation state for [`extract_sse_tool_calls`], mirroring the
/// live inspector's batch lifecycle (`batch_complete` → `finalize` →
/// `reset_batch`): the accumulator RESETS at every completion boundary
/// (`finish_reason` for all tool-call choices, or `[DONE]`). Without the
/// reset, two sequential tool-call batches reusing the same
/// `(choice, tool_call)` indices would concatenate (`safe`+`danger` →
/// `safedanger`) and a denied second call would be evaluated under a mangled
/// name — a bypass under `default_action: allow`.
struct BufferedSseBatches {
    acc: StreamingToolCallAccumulator,
    finished: std::collections::HashSet<usize>,
    saw_tool_calls: bool,
    extract: BufferedSseExtract,
}

impl BufferedSseBatches {
    fn new() -> Self {
        Self {
            acc: StreamingToolCallAccumulator::default(),
            finished: std::collections::HashSet::new(),
            saw_tool_calls: false,
            extract: BufferedSseExtract {
                calls: Vec::new(),
                ungovernable: false,
                ambiguous: false,
                unreadable_shape: false,
                model: None,
                provider: None,
            },
        }
    }

    /// Seal the pending batch at a completion boundary: fold its calls (under
    /// their TRUE per-batch names) and its ungovernable state into the
    /// extract, then reset the accumulator for the next batch. Uses the same
    /// single checked-finalization pass as the live streaming finalizer so
    /// argument ambiguity is screened once per call.
    fn seal_batch(&mut self) {
        if !self.saw_tool_calls {
            return;
        }
        match self.acc.finalize_checked() {
            Err(CheckedFinalizeError::AmbiguousArguments) => {
                self.extract.ungovernable = true;
                self.extract.ambiguous = true;
            }
            Err(CheckedFinalizeError::Ungovernable) => self.extract.ungovernable = true,
            Ok(calls) => self.extract.calls.extend(calls),
        }
        self.acc = StreamingToolCallAccumulator::default();
        self.finished.clear();
        self.saw_tool_calls = false;
    }

    /// Fold one stream frame.
    fn on_frame(&mut self, frame: &Value) {
        if self.extract.model.is_none()
            && let Some(m) = stream_frame_model(frame)
        {
            self.extract.model = Some(m.to_string());
        }
        if self.extract.provider.is_none()
            && let Some(p) = stream_frame_provider(frame)
        {
            self.extract.provider = Some(p);
        }
        if frame_has_tool_calls(frame) {
            self.saw_tool_calls = true;
            self.acc.push_frame(frame);
            if frame_carries_unclaimed_tool_call_marker(frame) {
                self.extract.unreadable_shape = true;
            }
        } else if body_carries_tool_call_marker(frame) {
            // Buffered mirror of the live inspector's unreadable-shape cut: a
            // tool-call marker no provider accumulator claimed cannot be
            // extracted from.
            self.extract.unreadable_shape = true;
        }
        self.close_finished_batch(frame);
    }

    /// Seal the batch once every choice holding tool-call deltas has finished
    /// (the live inspector's `batch_complete`).
    fn close_finished_batch(&mut self, frame: &Value) {
        self.acc.note_call_end(frame);
        collect_finished_choices(frame, &self.acc, &mut self.finished);
        if self.saw_tool_calls && self.acc.choices_finished(&self.finished) {
            self.seal_batch();
        }
    }

    /// Fold one record of a JSON record stream or element of a frame array.
    ///
    /// A record in a stream-frame shape (a Gemini chunk, an OpenAI delta) goes
    /// through the accumulator. Any other is a document that carries its calls
    /// whole (an Ollama `message.tool_calls[]`) and is read by the buffered
    /// extractors, under the rules one complete response document is.
    fn on_record(&mut self, record: &Value) {
        if frame_has_tool_calls(record) {
            self.on_frame(record);
            return;
        }
        let document = BufferedSseExtract::from_document(record);
        self.extract.ungovernable |= document.ungovernable;
        self.extract.ambiguous |= document.ambiguous;
        self.extract.unreadable_shape |= document.unreadable_shape;
        self.extract.calls.extend(document.calls);
        if self.extract.model.is_none() {
            self.extract.model = document.model;
        }
        if self.extract.provider.is_none() {
            self.extract.provider = document.provider;
        }
        self.close_finished_batch(record);
    }

    fn on_event(&mut self, event: &[u8]) {
        match classify_event(event) {
            SseEvent::Frame(frame) => self.on_frame(&frame),
            // `[DONE]` is a definitive batch boundary even when no
            // `finish_reason` frame arrived.
            SseEvent::Done => self.seal_batch(),
            // Buffered mirror of the live inspector's ambiguous-frame cut: a
            // `data:` payload whose objects carry duplicate member names cannot
            // be extracted from faithfully, so the whole body is ungovernable
            // and `govern_buffered_sse` fails closed in enforce mode.
            SseEvent::Ambiguous => {
                self.extract.ungovernable = true;
                self.extract.ambiguous = true;
            }
            SseEvent::Uninspectable => self.extract.ungovernable = true,
            SseEvent::OtherData | SseEvent::NoData => {}
        }
    }
}

/// Accumulate the complete OpenAI tool calls from a fully-buffered SSE body.
/// Used when a `text/event-stream` response is delivered on the buffered path
/// (streaming inspection disabled, an encoded SSE response decoded first,
/// another buffering plugin, or a content-type-rewrite guard kept it buffered)
/// instead of through the streaming inspector, so its tool calls are still
/// governed rather than forwarded uninspected. Batches are collected per
/// completion boundary (see [`BufferedSseBatches`]) so every batch's calls are
/// governed under their true names.
fn extract_sse_tool_calls(body: &[u8]) -> BufferedSseExtract {
    let mut batches = BufferedSseBatches::new();
    let Ok(text) = std::str::from_utf8(body) else {
        // Non-UTF-8 SSE bytes: nothing extractable. `govern_buffered_sse`
        // pre-screens these and fails closed BEFORE extraction (opaque
        // parity with the live inspector); this fallback only keeps
        // extraction itself total.
        return batches.extract;
    };
    let mut event: Vec<&str> = Vec::new();
    // Spec-terminator-aware line split (`\r\n` / `\r` / `\n` — see
    // [`sse_lines`]): a blank line of any terminator form separates events,
    // so a CR-only stream is parsed identically to the live inspector.
    for line in sse_lines(text) {
        if line.is_empty() {
            if !event.is_empty() {
                batches.on_event(event.join("\n").as_bytes());
                event.clear();
            }
        } else {
            event.push(line);
        }
    }
    if !event.is_empty() {
        batches.on_event(event.join("\n").as_bytes());
    }
    // A trailing batch with no completion boundary (stream cut early) is
    // still surfaced for governance — the mirror of the live inspector's
    // `on_end` finalize.
    batches.seal_batch();
    batches.extract
}

/// Accumulate the complete tool calls from a stream delivered as JSON records
/// (newline-delimited JSON) or as one JSON array of frames.
fn extract_record_tool_calls(records: &[Value]) -> BufferedSseExtract {
    let mut batches = BufferedSseBatches::new();
    for record in records {
        batches.on_record(record);
    }
    batches.seal_batch();
    batches.extract
}

fn tool_call_from(name: &str, args: Option<&Value>) -> ToolCall {
    // A JSON STRING argument payload is a second, independently parsed document
    // that the enclosing body's duplicate-member screen could not see into, so
    // screen its content here. A non-string `Value` came from the enclosing
    // document and was already screened with it.
    let mut args_ambiguous = false;
    let (raw_args, parsed_args) = match args {
        Some(Value::String(s)) => {
            args_ambiguous = json_dup_keys::str_ambiguity(s).is_some();
            (s.clone(), serde_json::from_str::<Value>(s).ok())
        }
        Some(value) => (value.to_string(), Some(value.clone())),
        None => (String::new(), None),
    };
    ToolCall {
        name: name.to_string(),
        raw_args,
        parsed_args,
        args_ambiguous,
        a2a_method: false,
    }
}

/// Tool calls extracted from a buffered provider response, plus the
/// governability signal every caller needs.
struct ResponseToolCallExtract {
    calls: Vec<ToolCall>,
    /// A tool call was present that cannot be policy-checked (missing or
    /// non-string name, a malformed container, or duplicate-member argument
    /// bytes). Callers fail closed in enforce mode and forward in dry-run.
    ungovernable: bool,
}

impl ResponseToolCallExtract {
    fn empty() -> Self {
        Self {
            calls: Vec::new(),
            ungovernable: false,
        }
    }

    /// Record one governable call, or mark the batch ungovernable when the
    /// provider entry carries no checkable name. Policy is keyed by name, so a
    /// nameless entry must be SURFACED rather than silently dropped — the one
    /// choke point every provider arm below goes through, so none of them can
    /// drift back into dropping calls.
    fn push_named(&mut self, name: Option<&str>, args: Option<&Value>) {
        match name.filter(|name| !name.is_empty()) {
            Some(name) => self.calls.push(tool_call_from(name, args)),
            None => self.ungovernable = true,
        }
    }

    /// Whether `json`, the document this was extracted from, carries a live
    /// tool-call marker no extractor read. When calls WERE extracted, only a
    /// marker outside the locations they were read from counts.
    fn leaves_marker_unread(&self, json: &Value) -> bool {
        if self.calls.is_empty() {
            body_carries_tool_call_marker(json)
        } else {
            body_carries_unclaimed_tool_call_marker(json)
        }
    }

    /// Whether any extracted call carried duplicate-member argument bytes, so
    /// callers can pick the ambiguity-specific fixed reason.
    fn args_ambiguous(&self) -> bool {
        self.calls.iter().any(|call| call.args_ambiguous)
    }
}

/// JSON member names that name a tool/function call in every provider dialect
/// this gateway proxies, in both the snake_case and camelCase spellings the
/// various JSON mappings emit.
const TOOL_CALL_MARKER_KEYS: &[&str] = &[
    "tool_calls",
    "toolCalls",
    "tool_call",
    "toolCall",
    "tool_use",
    "toolUse",
    "function_call",
    "functionCall",
    "function_calls",
    "functionCalls",
    // Cohere v1 streams a call's arguments under this name before the event
    // that carries the complete `tool_calls`.
    "tool_call_delta",
];

/// `"type"` discriminator values that tag a block as a tool/function call.
/// Matched exactly, so OpenAI's `function_call_output` input item (and other
/// prefixed relatives) are not claimed.
///
/// `server_tool_use` belongs only here and not among the keys above: every
/// Anthropic answer that used a server tool counts the uses in a
/// `usage.server_tool_use` object, which is no call.
const TOOL_CALL_MARKER_TYPES: &[&str] = &[
    "tool_use",
    "toolUse",
    "server_tool_use",
    "mcp_tool_use",
    "function_call",
    "custom_tool_call",
    "tool-call",
];

/// Whether `block` is itself a tool call tagged with the `marker` type.
///
/// Anthropic tags the call of a tool it runs itself, one of its server tools or
/// a tool of a connected MCP server, with a type of its own. Such a block has
/// the `name` and `input` of a `tool_use` block, so the `tool_use` marker covers
/// all three.
fn is_typed_tool_use(block: &Value, marker: &str) -> bool {
    match block.get("type").and_then(Value::as_str) {
        Some("server_tool_use" | "mcp_tool_use") => marker == "tool_use",
        kind => kind == Some(marker),
    }
}

/// Node budget for [`body_carries_tool_call_marker`]. Every JSON value occupies
/// at least one byte of its source document, and every governed document is
/// bounded by [`MAX_PARSE_BYTES`] (buffered bodies, decoded bodies, and SSE
/// frames under the equal [`MAX_STREAM_HOLD_BYTES`] hold cap), so this budget
/// always covers the whole document: a large payload with no tool surface (a
/// batch of embedding vectors, a long numeric array) is scanned to the end and
/// never rejected for its size alone. Exhausting it could only mean an
/// out-of-contract input, which is still reported as a marker (fail closed).
const TOOL_MARKER_SCAN_MAX_NODES: usize = MAX_PARSE_BYTES + 1;

/// Whether `json` carries a live tool-call marker ANYWHERE in the document.
///
/// This is the fail-closed backstop for provider shapes the extractors below
/// do not read: paired with "and no call was extracted", a marker means the
/// tool surface was present but unreadable, so `calls.is_empty()` is an
/// extraction FAILURE rather than proof the response carries no tool call.
/// Scoping the unknown-shape posture to a positive marker (instead of "any AI
/// response whose envelope is unfamiliar") is what keeps embeddings,
/// moderations, image, and plain-text completion responses — which have no
/// tool surface at all — out of enforce-mode rejection.
///
/// Empty and `null` containers (`"tool_calls": []`, `"tool_calls": null`) are
/// the documented "no calls" shapes and are NOT markers. The walk is iterative
/// (no recursion on backend-controlled nesting), keeps one iterator per open
/// container so its memory is bounded by nesting depth rather than width, and
/// is bounded by [`TOOL_MARKER_SCAN_MAX_NODES`].
fn body_carries_tool_call_marker(json: &Value) -> bool {
    tool_call_marker_walk(json, &HashSet::new())
}

/// Whether `json` carries a live tool-call marker OUTSIDE every location an
/// extractor already read ([`claimed_response_tool_call_nodes`]).
///
/// Used when at least one call WAS extracted: the unknown-shape backstop then
/// still covers a second call placed in a location no extractor reads (a
/// normalizing client runtime may honor both), instead of being disabled by
/// the readable sibling. Claimed subtrees — including the argument documents
/// inside them — are skipped, so marker-like names inside a call's own
/// arguments never count.
fn body_carries_unclaimed_tool_call_marker(json: &Value) -> bool {
    tool_call_marker_walk(json, &claimed_response_tool_call_nodes(json))
}

/// SSE-frame mirror of [`body_carries_unclaimed_tool_call_marker`] for a frame
/// a streaming accumulator consumed.
fn frame_carries_unclaimed_tool_call_marker(frame: &Value) -> bool {
    tool_call_marker_walk(frame, &claimed_stream_frame_nodes(frame))
}

/// Address of a node inside a borrowed document, for the claimed-node sets.
/// Only compared while the document is borrowed, so addresses stay valid.
fn node_addr(value: &Value) -> usize {
    std::ptr::from_ref(value).addr()
}

fn tool_call_marker_walk(json: &Value, claimed: &HashSet<usize>) -> bool {
    enum Open<'a> {
        Array(std::slice::Iter<'a, Value>),
        Object(serde_json::map::Iter<'a>),
    }
    let mut budget = TOOL_MARKER_SCAN_MAX_NODES;
    let mut open: Vec<Open<'_>> = Vec::new();
    let mut next: Option<&Value> = Some(json);
    loop {
        if let Some(value) = next.take() {
            if claimed.contains(&node_addr(value)) {
                continue;
            }
            if budget == 0 {
                // Could not finish the scan: cannot prove the absence of a
                // tool call, so report one (fail closed) rather than allow.
                return true;
            }
            budget -= 1;
            match value {
                Value::Object(map) => {
                    let tagged = map
                        .get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|kind| TOOL_CALL_MARKER_TYPES.contains(&kind));
                    if tagged {
                        return true;
                    }
                    open.push(Open::Object(map.iter()));
                }
                Value::Array(items) => open.push(Open::Array(items.iter())),
                _ => {}
            }
            continue;
        }
        let step = match open.last_mut() {
            None => return false,
            Some(Open::Array(items)) => items.next().map(|child| (None, child)),
            Some(Open::Object(members)) => members.next().map(|(key, child)| (Some(key), child)),
        };
        let Some((key, child)) = step else {
            open.pop();
            continue;
        };
        if key.is_some_and(|key| TOOL_CALL_MARKER_KEYS.contains(&key.as_str()))
            && !claimed.contains(&node_addr(child))
            && tool_call_marker_is_live(child)
        {
            return true;
        }
        next = Some(child);
    }
}

/// Every node an [`extract_response_tool_calls`] provider extractor reads a
/// call from, mirroring each extractor's own claim conditions. Must change in
/// step with the extractors.
fn claimed_response_tool_call_nodes(json: &Value) -> HashSet<usize> {
    let mut claimed = HashSet::new();
    // OpenAI Chat Completions.
    if let Some(choices) = json.get("choices").and_then(Value::as_array) {
        for message in choices.iter().filter_map(|choice| choice.get("message")) {
            for key in ["tool_calls", "function_call"] {
                if let Some(node) = message.get(key) {
                    claimed.insert(node_addr(node));
                }
            }
        }
    }
    // OpenAI Responses `output[]` call items.
    if let Some(output) = json.get("output").and_then(Value::as_array) {
        for item in output
            .iter()
            .filter(|item| responses_call_input_key(item).is_some())
        {
            claimed.insert(node_addr(item));
        }
    }
    // Anthropic Messages `content[]` tool_use blocks (same claim as the
    // extractor: envelope discriminator or a typed tool_use block).
    let anthropic_envelope = json.get("type").and_then(Value::as_str) == Some("message")
        || json.get("role").and_then(Value::as_str) == Some("assistant");
    if let Some(blocks) = json.get("content").and_then(Value::as_array) {
        let holds_tool_use = blocks
            .iter()
            .any(|block| is_typed_tool_use(block, "tool_use"));
        if anthropic_envelope || holds_tool_use {
            claim_tool_use_blocks(blocks, "tool_use", &mut claimed);
        }
    }
    // Bedrock Converse `output.message.content[]` toolUse blocks.
    if let Some(blocks) = json
        .get("output")
        .filter(|output| output.is_object())
        .and_then(|output| output.get("message"))
        .and_then(|message| message.get("content"))
        .and_then(Value::as_array)
    {
        claim_tool_use_blocks(blocks, "toolUse", &mut claimed);
    }
    // Google Gemini `candidates[].content.parts[]` function calls.
    if let Some(candidates) = json.get("candidates").and_then(Value::as_array) {
        claim_gemini_function_calls(candidates, &mut claimed);
    }
    // Cohere v2 `message.tool_calls`.
    if let Some(message) = json.get("message").filter(|message| message.is_object())
        && (message.get("role").and_then(Value::as_str).is_some()
            || message.get("tool_calls").is_some())
        && let Some(tool_calls) = message.get("tool_calls")
    {
        claimed.insert(node_addr(tool_calls));
    }
    claimed
}

/// The resolved call object of each `content[]` block the shared
/// `extract_tool_use_blocks` walker reads.
fn claim_tool_use_blocks(blocks: &[Value], marker: &str, claimed: &mut HashSet<usize>) {
    for block in blocks {
        if is_typed_tool_use(block, marker) {
            claimed.insert(node_addr(block));
        } else if let Some(nested) = block.get(marker) {
            claimed.insert(node_addr(nested));
        }
    }
}

fn claim_gemini_function_calls(candidates: &[Value], claimed: &mut HashSet<usize>) {
    for part in candidates
        .iter()
        .filter_map(|candidate| candidate.get("content"))
        .filter_map(|content| content.get("parts"))
        .filter_map(Value::as_array)
        .flatten()
    {
        if let Some(call) = gemini_function_call(part) {
            claimed.insert(node_addr(call));
        }
    }
}

/// Every node of one SSE frame a streaming accumulator
/// ([`StreamingToolCallAccumulator::push_frame`]) reads, mirroring each
/// provider arm's claim conditions. Must change in step with those arms.
fn claimed_stream_frame_nodes(frame: &Value) -> HashSet<usize> {
    let mut claimed = HashSet::new();
    // OpenAI Chat Completions deltas.
    if let Some(choices) = frame.get("choices").and_then(Value::as_array) {
        for delta in choices.iter().filter_map(|choice| choice.get("delta")) {
            for key in ["tool_calls", "function_call"] {
                if let Some(node) = delta.get(key) {
                    claimed.insert(node_addr(node));
                }
            }
        }
    }
    match frame.get("type").and_then(Value::as_str) {
        // Anthropic Messages.
        Some("message_start") => {
            for block in anthropic_message_start_blocks(frame) {
                if is_typed_tool_use(block, "tool_use") {
                    claimed.insert(node_addr(block));
                }
            }
        }
        Some("content_block_start") => {
            if let Some(block) = frame.get("content_block") {
                claimed.insert(node_addr(block));
            }
        }
        Some("content_block_delta") => {
            if let Some(delta) = frame.get("delta") {
                claimed.insert(node_addr(delta));
            }
        }
        // Cohere v2.
        Some("tool-call-start") | Some("tool-call-delta") => {
            if let Some(tool_calls) = frame
                .get("delta")
                .and_then(|delta| delta.get("message"))
                .and_then(|message| message.get("tool_calls"))
            {
                claimed.insert(node_addr(tool_calls));
            }
        }
        // OpenAI Responses events.
        Some(kind) if kind.starts_with("response.") => {
            // No other event has an `item`, so nothing reads it there.
            let has_item = matches!(
                kind,
                "response.output_item.added" | "response.output_item.done"
            );
            if let Some(item) = frame
                .get("item")
                .filter(|item| has_item && responses_call_input_key(item).is_some())
            {
                claimed.insert(node_addr(item));
            }
            if let Some(output) = frame
                .get("response")
                .and_then(|response| response.get("output"))
                .and_then(Value::as_array)
            {
                for item in output
                    .iter()
                    .filter(|item| responses_call_input_key(item).is_some())
                {
                    claimed.insert(node_addr(item));
                }
            }
        }
        _ => {}
    }
    // Google Gemini.
    if let Some(candidates) = frame.get("candidates").and_then(Value::as_array) {
        claim_gemini_function_calls(candidates, &mut claimed);
    }
    claimed
}

/// Whether a tool-call marker member actually carries a call. `null`, an empty
/// array, and an empty object are the provider "no calls" shapes.
fn tool_call_marker_is_live(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
        // A scalar under a tool-call key is malformed rather than empty; the
        // per-provider extractors already classify it, and reporting a marker
        // here keeps the two from disagreeing.
        _ => true,
    }
}

/// Extract every buffered provider tool-call shape this plugin understands.
///
/// Supported envelopes (all screened in one pass, because a response
/// transformer can leave more than one of them in a single body):
/// - **OpenAI Chat Completions** — `choices[].message.tool_calls[]` and the
///   legacy `choices[].message.function_call`.
/// - **OpenAI Responses** — `output[]` items of `type: "function_call"` or
///   `"custom_tool_call"`.
/// - **Anthropic Messages** — `content[]` blocks of `type: "tool_use"`,
///   `"server_tool_use"` or `"mcp_tool_use"`.
/// - **Amazon Bedrock Converse** — `output.message.content[].toolUse`.
/// - **Google Gemini** — `candidates[].content.parts[].functionCall`.
/// - **Cohere v2 chat** and **Ollama `/api/chat`** —
///   `message.tool_calls[].function` (Ollama `arguments` is an object).
///
/// Returns [`ResponseToolCallExtract`], bringing every provider path to the
/// same parity the OpenAI path already had with [`extract_sse_tool_calls`] /
/// the streaming accumulator: an entry that cannot be policy-checked — a
/// missing or non-string name, or a container that is not an array — must be
/// SURFACED rather than silently dropped, or an all-unnamed batch would yield
/// `calls.is_empty()` and slide past even `default_action: deny`. Callers fail
/// closed in enforce mode and forward in dry-run, exactly like the streaming
/// finalizer. Two deliberate divergences from streaming:
/// - Non-string argument payloads are GOVERNABLE here: the buffered value is
///   fully available, so `tool_call_from` evaluates (and the redaction
///   transform rewrites) the concrete JSON — unlike streaming, where
///   non-string argument deltas are never accumulated and thus uncheckable.
///   This is also why Anthropic `input` / Gemini `args` / Bedrock `input`
///   objects are governable without normalization.
/// - A `null` `tool_calls` / `function_call` / `content` is the documented
///   "no calls" shape (OpenAI emits it on content-only responses), NOT
///   ungovernable.
fn extract_response_tool_calls(json: &Value) -> ResponseToolCallExtract {
    let mut extract = ResponseToolCallExtract::empty();
    extract_openai_chat_tool_calls(json, &mut extract);
    extract_openai_responses_tool_calls(json, &mut extract);
    extract_anthropic_tool_calls(json, &mut extract);
    extract_bedrock_tool_calls(json, &mut extract);
    extract_gemini_tool_calls(json, &mut extract);
    extract_cohere_tool_calls(json, &mut extract);
    // A `function.arguments` JSON STRING whose content carries duplicate object
    // member names is a second document the enclosing body screen could not see
    // into. It is checkable in form but not in meaning, so it joins the
    // ungovernable class rather than being evaluated on a last-wins collapse
    // the client's parser may not share (advisory `GHSA-c78j-5w9p-cpq6`).
    extract.ungovernable |= extract.args_ambiguous();
    extract
}

/// OpenAI Chat Completions: `choices[].message.tool_calls[]` plus the legacy
/// `choices[].message.function_call`. Mistral and every OpenAI-compatible
/// backend use this shape.
fn extract_openai_chat_tool_calls(json: &Value, extract: &mut ResponseToolCallExtract) {
    let Some(choices) = json.get("choices").and_then(Value::as_array) else {
        return;
    };
    for choice in choices {
        let Some(message) = choice.get("message") else {
            continue;
        };
        // Same container classification the SSE paths use (shared choke point).
        match classify_tool_calls_container(message.get("tool_calls")) {
            ToolCallsContainer::Array(tool_calls) => {
                for tc in tool_calls {
                    extract_openai_function_entry(tc.get("function"), extract);
                }
            }
            // Absent or explicitly-null: no tool calls for this choice.
            ToolCallsContainer::None => {}
            // `tool_calls` present but not an array: not a checkable shape.
            ToolCallsContainer::Malformed => extract.ungovernable = true,
        }
        match message.get("function_call") {
            Some(Value::Null) | None => {}
            Some(function_call) => {
                let name = function_call.get("name").and_then(Value::as_str);
                extract.push_named(name, function_call.get("arguments"));
            }
        }
    }
}

/// One `{"function": {"name": …, "arguments": …}}` entry, shared by the OpenAI
/// and Cohere v2 buffered containers. A missing `function` object is itself an
/// unnamed entry and therefore ungovernable, not a skip.
fn extract_openai_function_entry(function: Option<&Value>, extract: &mut ResponseToolCallExtract) {
    let name = function.and_then(|f| f.get("name")).and_then(Value::as_str);
    extract.push_named(name, function.and_then(|f| f.get("arguments")));
}

/// OpenAI Responses API: `output[]` items that call a tool of the client, with
/// the `name` and the input that [`responses_call_input_key`] finds. Bedrock
/// Converse also uses a top-level `output`, but as an OBJECT — the array check
/// keeps the two apart.
fn extract_openai_responses_tool_calls(json: &Value, extract: &mut ResponseToolCallExtract) {
    let Some(output) = json.get("output").and_then(Value::as_array) else {
        return;
    };
    for item in output {
        let Some(input_key) = responses_call_input_key(item) else {
            continue;
        };
        let name = item.get("name").and_then(Value::as_str);
        extract.push_named(name, item.get(input_key));
    }
}

/// Anthropic Messages: `content[]` blocks of `type: "tool_use"` carrying `name`
/// plus an `input` OBJECT (not a JSON string). The blocks of a tool the
/// provider runs count as `tool_use` blocks here ([`is_typed_tool_use`]).
///
/// Claimed when the body carries the `type: "message"` / `role: "assistant"`
/// envelope discriminators Anthropic always sends, OR when the `content` array
/// itself holds a `tool_use` block. The second condition matters: without it a
/// `tool_use` block under a rewritten envelope would extract nothing and only
/// reach the fail-closed marker backstop, when it can simply be governed. An
/// unrelated REST body whose `content` array holds no `tool_use` block is
/// never claimed.
fn extract_anthropic_tool_calls(json: &Value, extract: &mut ResponseToolCallExtract) {
    let envelope = json.get("type").and_then(Value::as_str) == Some("message")
        || json.get("role").and_then(Value::as_str) == Some("assistant");
    match json.get("content") {
        Some(Value::Array(blocks)) => {
            let holds_tool_use = blocks
                .iter()
                .any(|block| is_typed_tool_use(block, "tool_use"));
            if envelope || holds_tool_use {
                extract_tool_use_blocks(blocks, "tool_use", "input", extract);
            }
        }
        // Present, non-null, and not an array under an Anthropic envelope: an
        // unreadable container that could hide a `tool_use` block. A `content`
        // STRING is Anthropic's plain-text convenience shape and carries none.
        Some(value) if envelope && !value.is_null() && !value.is_string() => {
            extract.ungovernable = true;
        }
        _ => {}
    }
}

/// Amazon Bedrock Converse: `output.message.content[]` blocks carrying a
/// `toolUse` object (`{toolUseId, name, input}`).
fn extract_bedrock_tool_calls(json: &Value, extract: &mut ResponseToolCallExtract) {
    let Some(message) = json
        .get("output")
        .filter(|output| output.is_object())
        .and_then(|output| output.get("message"))
    else {
        return;
    };
    match message.get("content") {
        None | Some(Value::Null) => {}
        Some(Value::Array(blocks)) => extract_tool_use_blocks(blocks, "toolUse", "input", extract),
        // Present, non-null, and not an array: an unreadable container that
        // could hide a `toolUse` block.
        Some(_) => extract.ungovernable = true,
    }
}

/// Shared block walker for the two `content[]`-of-blocks providers.
///
/// `marker` selects the block discriminator: Anthropic tags the block itself
/// with `{"type": "tool_use", "name": …}` while Bedrock nests the call under a
/// `{"toolUse": {"name": …}}` key. `args_key` names the argument object inside
/// the resolved block.
fn extract_tool_use_blocks(
    blocks: &[Value],
    marker: &str,
    args_key: &str,
    extract: &mut ResponseToolCallExtract,
) {
    for block in blocks {
        let call = if is_typed_tool_use(block, marker) {
            block
        } else if let Some(nested) = block.get(marker) {
            nested
        } else {
            continue;
        };
        let name = call.get("name").and_then(Value::as_str);
        extract.push_named(name, call.get(args_key));
    }
}

/// Mutable analogue of [`extract_tool_use_blocks`]'s per-block resolution.
///
/// Probe the typed vs nested form immutably first so the returned `&mut Value`
/// is a single unique borrow: either the block itself (`{"type": marker, …}`)
/// or the nested object (`{marker: {…}}`). Both providers accept both spellings.
fn tool_use_block_call_mut<'a>(block: &'a mut Value, marker: &str) -> Option<&'a mut Value> {
    let typed = is_typed_tool_use(block, marker);
    let nested = !typed && block.get(marker).is_some();
    if typed {
        Some(block)
    } else if nested {
        block.get_mut(marker)
    } else {
        None
    }
}

/// Google Gemini / Vertex: `candidates[].content.parts[].functionCall`
/// (`{name, args}`). The `function_call` spelling is accepted alongside the
/// canonical camelCase one because the protobuf-JSON mapping emits both.
fn extract_gemini_tool_calls(json: &Value, extract: &mut ResponseToolCallExtract) {
    let Some(candidates) = json.get("candidates").and_then(Value::as_array) else {
        return;
    };
    for candidate in candidates {
        let Some(parts) = candidate
            .get("content")
            .and_then(|content| content.get("parts"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for part in parts {
            let Some(call) = gemini_function_call(part) else {
                continue;
            };
            let name = call.get("name").and_then(Value::as_str);
            extract.push_named(name, call.get("args"));
        }
    }
}

/// The `functionCall` object of a Gemini content part, under either JSON
/// spelling. Shared by the buffered extractor and the streaming accumulator.
fn gemini_function_call(part: &Value) -> Option<&Value> {
    part.get("functionCall")
        .or_else(|| part.get("function_call"))
        .filter(|call| call.is_object())
}

/// Cohere v2 `/v2/chat` and Ollama `/api/chat`: a top-level `message` object
/// carrying `tool_calls[].function.{name, arguments}` (a JSON string from
/// Cohere, as in the OpenAI shape; an object from Ollama).
fn extract_cohere_tool_calls(json: &Value, extract: &mut ResponseToolCallExtract) {
    let Some(message) = json.get("message").filter(|message| message.is_object()) else {
        return;
    };
    // Only an assistant message envelope — never an arbitrary `message` object
    // on an unrelated REST body.
    let assistant = message.get("role").and_then(Value::as_str).is_some()
        || message.get("tool_calls").is_some();
    if !assistant {
        return;
    }
    match classify_tool_calls_container(message.get("tool_calls")) {
        ToolCallsContainer::Array(tool_calls) => {
            for tc in tool_calls {
                extract_openai_function_entry(tc.get("function"), extract);
            }
        }
        ToolCallsContainer::None => {}
        ToolCallsContainer::Malformed => extract.ungovernable = true,
    }
}

/// Tool definition names extracted from a request body, plus the ungovernable
/// channel the response extractor already had.
#[derive(Default)]
struct RequestToolDefinitionExtract<'a> {
    /// Every name once, in the order of the request.
    names: Vec<DefinedName<'a>>,
    seen: HashSet<DefinedName<'a>>,
    /// A definition entry was present that no known provider shape can name,
    /// so it cannot be checked against the `tools` policy map. Enforce mode
    /// fails closed; dry-run records and forwards.
    ungovernable: bool,
}

impl<'a> RequestToolDefinitionExtract<'a> {
    fn push(&mut self, name: &'a str, defined_as: DefinedAs) {
        let defined = DefinedName { name, defined_as };
        if self.seen.insert(defined) {
            self.names.push(defined);
        }
    }

    /// Record one definition name, or mark the request ungovernable when the
    /// entry carries no checkable name.
    fn push_named(&mut self, name: Option<&'a Value>, defined_as: DefinedAs) {
        match name.and_then(Value::as_str).filter(|name| !name.is_empty()) {
            Some(name) => self.push(name, defined_as),
            None => self.ungovernable = true,
        }
    }
}

/// Extract tool definition names a request exposes to the model, across every
/// provider shape this gateway proxies:
/// - **OpenAI / Mistral / Cohere v2** — `tools[].function.name`, the custom tools
///   `tools[].custom.name`, and the legacy `functions[].name`.
/// - **OpenAI Responses** — `tools[].name`; the name of a namespace and the names
///   of the tools in it; and the tools that an `mcp_list_tools` or
///   `tool_search_output` input item replays.
/// - **Anthropic** — `tools[].name` (alongside `input_schema`), including the
///   server-tool entries that carry both `type` and `name`.
/// - **Google Gemini** — `tools[].functionDeclarations[].name` (the
///   `function_declarations` spelling is accepted too), and the built-in tools
///   that a member turns on (`tools[].googleSearch`), under the member's name.
/// - **Amazon Bedrock Converse** — `toolConfig.tools[].toolSpec.name` and
///   `systemTool.name`, and the same in a bare `tools[]`. A `cachePoint` is no
///   tool.
///
/// A provider BUILT-IN entry that carries a `type` but no name of its own
/// (OpenAI Responses `{"type": "code_interpreter"}` and friends) is governed
/// under its `type` rather than treated as unreadable: those are real
/// capabilities an operator wants in the `tools` policy map, and refusing them
/// outright would reject legitimate traffic. The type is governed beside a name
/// as well, unless the name says what the tool is ([`is_type_of_fixed_name`]).
/// Only an entry that yields no name under ANY of these rules is ungovernable.
///
/// A batch envelope (Anthropic Message Batches, Gemini `batchGenerateContent`)
/// carries many complete requests, so the definitions of every entry are read.
fn extract_request_tool_definitions(json: &Value) -> RequestToolDefinitionExtract<'_> {
    let mut extract = RequestToolDefinitionExtract::default();
    for_each_request_document(json, &mut |request| {
        collect_request_tool_definitions(request, &mut extract);
    });
    extract
}

/// Walk the tool lists of one request: its own, and those its input items
/// replay.
fn collect_request_tool_definitions<'a>(
    json: &'a Value,
    extract: &mut RequestToolDefinitionExtract<'a>,
) {
    for (list, container) in tool_lists(json) {
        for entry in tool_list_entries(container, extract) {
            match list {
                ToolList::Functions => extract.push_named(entry.get("name"), DefinedAs::Tool),
                ToolList::Tools | ToolList::ToolConfig => {
                    collect_tool_definition_names(entry, DefinedAs::Tool, extract);
                }
            }
        }
    }
    for (_, replayed, container) in replayed_tool_lists(json) {
        let defined_as = match replayed {
            ReplayedTools::McpListing => DefinedAs::ToolOfType(MCP_TOOL_TYPE),
            ReplayedTools::SearchResult => DefinedAs::Tool,
        };
        for entry in tool_list_entries(container, extract) {
            collect_tool_definition_names(entry, defined_as, extract);
        }
    }
}

/// The entries of one `tools[]`-shaped container, preserving the absent / empty /
/// unreadable distinction.
fn tool_list_entries<'a>(
    container: &'a Value,
    extract: &mut RequestToolDefinitionExtract<'a>,
) -> &'a [Value] {
    match container {
        Value::Array(entries) => entries,
        Value::Null => &[],
        // Present but not an array: an unreadable container that could hide a
        // disallowed definition.
        _ => {
            extract.ungovernable = true;
            &[]
        }
    }
}

/// Collect every policy name that one `tools[]` entry exposes, across the
/// provider shapes documented on [`extract_request_tool_definitions`].
///
/// An entry can have several shapes, and the request does not say which of them
/// the backend reads, so each has to be named. A member that is `null` is not
/// there. `defined_as` is what the entry's own name stands for.
fn collect_tool_definition_names<'a>(
    tool: &'a Value,
    defined_as: DefinedAs,
    extract: &mut RequestToolDefinitionExtract<'a>,
) {
    let tool_type = tool
        .get("type")
        .and_then(Value::as_str)
        .filter(|tool_type| !tool_type.is_empty() && *tool_type != "function");
    // Whether the entry has a name where an entry with a `type` keeps it, and
    // whether anything in it says what it defines.
    let mut named = false;
    let mut known = is_cache_point(tool);
    for (nested, value) in nested_tools(tool).filter(|(_, value)| !value.is_null()) {
        match nested {
            // OpenAI / Mistral / Cohere: `{"type": "function", "function":
            // {"name": …}}`.
            NestedTool::Function => {
                named = true;
                extract.push_named(value.get("name"), defined_as);
            }
            // Bedrock Converse: `{"toolSpec": {"name": …, "inputSchema": …}}`.
            NestedTool::ToolSpec => {
                known = true;
                extract.push_named(value.get("name"), defined_as);
            }
            // Google Gemini: `{"functionDeclarations": [{"name": …}, …]}`.
            NestedTool::Declarations => {
                known = true;
                for declaration in tool_list_entries(value, extract) {
                    extract.push_named(declaration.get("name"), defined_as);
                }
            }
            // OpenAI Chat Completions: `{"type": "custom", "custom": {"name":
            // …}}`. It does not name an entry of another type.
            NestedTool::Custom => {
                named |= tool_type.is_none_or(|tool_type| tool_type == CUSTOM_TOOL_TYPE);
                extract.push_named(value.get("name"), DefinedAs::ToolOfType(CUSTOM_TOOL_TYPE));
            }
            // OpenAI Responses: `{"type": "namespace", "name": …, "tools": […]}`.
            // A call names the tool alone, so the tool is governed like one
            // outside a namespace.
            NestedTool::Namespace => {
                for entry in tool_list_entries(value, extract) {
                    collect_tool_definition_names(entry, defined_as, extract);
                }
            }
        }
    }
    // Google Gemini: `{"googleSearch": {}}`, also beside `functionDeclarations`.
    for built_in in built_in_tools(tool) {
        known = true;
        extract.push(built_in.name, DefinedAs::BuiltIn(built_in.snake_case));
    }
    // Bedrock Converse: `{"systemTool": {"name": …}}`.
    if let Some(system_tool) = tool.get(SYSTEM_TOOL).filter(|value| !value.is_null()) {
        known = true;
        extract.push_named(system_tool.get("name"), defined_as);
    }
    // OpenAI Responses, Anthropic client tools and server tools: a bare `name`.
    if let Some(name) = tool.get("name").filter(|name| !name.is_null()) {
        named = true;
        extract.push_named(Some(name), defined_as);
    }
    match tool_type {
        // The ordinary type of a named client tool.
        Some(CUSTOM_TOOL_TYPE) if named => {}
        Some(tool_type) if named && is_type_of_fixed_name(tool_type) => {
            extract.push(tool_type, DefinedAs::TypeOfNamedTool);
        }
        // Provider built-in: govern it under its `type`. The client can choose a
        // name that stands beside it.
        Some(tool_type) => extract.push(tool_type, DefinedAs::Tool),
        // `type: "function"` counts as no type here: that shape MUST carry a
        // name.
        None => extract.ungovernable |= !named && !known,
    }
}

enum McpToolCallExtraction {
    Absent,
    Call(ToolCall),
    Malformed,
}

/// Extract a single tool call from an MCP JSON-RPC `tools/call` request while
/// preserving the distinction between an unrelated JSON-RPC method and a
/// governed call whose name cannot be policy-checked.
///
/// MCP permits omitting `params.arguments` for zero-argument tools; that case
/// is normalized to an empty JSON object before required-arg / regex / hash /
/// approval / JSON Schema evaluation (matching `mcp_gateway`). Provider
/// response shapes that omit `function.arguments` keep their distinct
/// semantics via [`tool_call_from`] and are not normalized here.
fn extract_mcp_tool_call(json: &Value) -> McpToolCallExtraction {
    if json.get("method").and_then(Value::as_str) != Some("tools/call") {
        return McpToolCallExtraction::Absent;
    }
    let Some(params) = json.get("params") else {
        return McpToolCallExtraction::Malformed;
    };
    let Some(name) = params
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
    else {
        return McpToolCallExtraction::Malformed;
    };
    match params.get("arguments") {
        None => McpToolCallExtraction::Call(ToolCall {
            name: name.to_string(),
            raw_args: "{}".to_string(),
            parsed_args: Some(json!({})),
            args_ambiguous: false,
            a2a_method: false,
        }),
        Some(arguments) => McpToolCallExtraction::Call(tool_call_from(name, Some(arguments))),
    }
}

/// Like [`extract_mcp_tool_call`], but remaps a gateway-authenticated aggregate
/// upstream alias to its public policy name when — and only when — the final
/// wire name exactly matches the trusted rewrite staged by `mcp_gateway`.
///
/// Final arguments remain the backend-visible values. Unrelated name changes,
/// missing trust, or a wire name that does not equal the staged upstream alias
/// keep the wire identity and therefore fail closed under deny-by-default.
fn extract_mcp_tool_call_for_policy(json: &Value, ctx: &RequestContext) -> McpToolCallExtraction {
    match extract_mcp_tool_call(json) {
        McpToolCallExtraction::Call(mut call) => {
            if let Some((public_name, upstream_name)) = &ctx.mcp_trusted_tool_name_rewrite
                && call.name == *upstream_name
            {
                call.name = public_name.clone();
            }
            McpToolCallExtraction::Call(call)
        }
        other => other,
    }
}

/// Extract an A2A JSON-RPC method as a name-governed "tool" (params as args).
/// MCP `tools/call` is handled separately, so it is skipped here.
fn extract_a2a_method(json: &Value) -> Option<ToolCall> {
    let method = json.get("method").and_then(Value::as_str)?;
    if method == "tools/call" {
        return None;
    }
    let canonical_method = super::a2a_gateway::canonical_a2a_method(method).unwrap_or(method);
    Some(ToolCall {
        a2a_method: true,
        ..tool_call_from(canonical_method, json.get("params"))
    })
}

fn request_model(json: &Value) -> Option<String> {
    json.get("model")
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn header_value<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    headers.get(name).map(String::as_str).or_else(|| {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    })
}

fn has_non_identity_content_encoding(headers: &HashMap<String, String>) -> bool {
    content_encoding_value(headers).is_some()
}

/// True for native gRPC (`application/grpc*`) and gRPC-Web
/// (`application/grpc-web*`) content types, including the `+json` variants.
/// Their bodies are length-prefixed wire frames owned by the gRPC/gRPC-Web
/// machinery, not a bare JSON document, so the governor releases them back to
/// the streaming path instead of buffering them for JSON inspection. Mirrors
/// `ai_request_guard`/`ai_rate_limiter`.
fn is_framed_grpc_content_type(content_type: &str) -> bool {
    crate::proxy::backend_dispatch::is_native_grpc_content_type(content_type.as_bytes())
        || crate::plugins::grpc_web::is_grpc_web_content_type(content_type)
}

/// Whether a request `Content-Type` labels a bare JSON document this plugin
/// governs. `application/grpc+json` / `application/grpc-web+json` carry a
/// `+json` suffix but their bodies are length-prefixed gRPC wire frames, not a
/// JSON document — on a mixed proxy those requests must be out of scope
/// (mirroring the response-side framed-gRPC release), not buffered and then
/// fail-closed as unparseable JSON.
fn is_governable_json_request_content_type(content_type: &str) -> bool {
    is_json_content_type(content_type) && !is_framed_grpc_content_type(content_type)
}

fn is_json_rpc_content_type(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .unwrap_or(content_type)
        .trim()
        .eq_ignore_ascii_case("application/json-rpc")
}

/// Whether the request was marked as streaming: an `Accept: text/event-stream`
/// header, a shared `ai_request_streaming` marker from an earlier plugin, or
/// this plugin's own `stream: true` request-body detection (set in
/// `before_proxy`). Used to scope streaming-only buffered inspection to the SSE
/// fallback of a streaming request rather than every JSON response.
fn request_is_streaming(ctx: &RequestContext) -> bool {
    is_sse_request(ctx)
        || ctx.metadata.get("ai_request_streaming").map(String::as_str) == Some("true")
        || ctx.metadata.get(STREAM_REQUESTED_KEY).map(String::as_str) == Some("true")
}

/// The serving-provider name an upstream AI routing plugin recorded, used for
/// approval webhook/cache correlation. Precedence: `ai_federation_provider`
/// (the unique `ai_federation` provider name) → `ai_stream_router.provider`
/// (the unique `ai_stream_router` provider name) → `ai_provider` (the coarse
/// provider type), so two configured providers of the same type/model/proxy
/// are never conflated into one approval decision or cache entry.
fn federation_provider(ctx: &RequestContext) -> Option<String> {
    [
        "ai_federation_provider",
        "ai_stream_router.provider",
        "ai_provider",
    ]
    .into_iter()
    .find_map(|key| ctx.metadata.get(key).filter(|p| !p.is_empty()).cloned())
}

/// Authority-qualified caller identity for approval correlation.
///
/// A mapped Consumer is identified by its namespace and record id (a username
/// can be deleted and re-created). An external principal is its subject
/// TOGETHER with the realm that verified it — the authentication mechanism and
/// its opaque verifying-authority digest — because a subject string is only
/// meaningful inside the authority that issued it. The digest is opaque (it
/// reveals no issuer or URL), so it is safe to send to the approval webhook.
fn correlation_principal(ctx: &RequestContext) -> Option<Value> {
    if let Some(consumer) = ctx.identified_consumer.as_ref() {
        return Some(json!({
            "kind": "consumer",
            "namespace": consumer.namespace,
            "id": consumer.id,
        }));
    }
    let subject = ctx.effective_identity()?;
    let realm = ctx.authenticated_identity_realm();
    Some(json!({
        "kind": "external",
        "subject": subject,
        "mechanism": realm.map(|realm| realm.mechanism()),
        "authority": realm.and_then(|realm| realm.authority().map(hex::encode)),
    }))
}

/// The non-identity `Content-Encoding` header value, trimmed, or `None` when
/// absent/empty/`identity`.
fn content_encoding_value(headers: &HashMap<String, String>) -> Option<&str> {
    header_value(headers, "content-encoding").and_then(non_identity_coding)
}

/// `coding` trimmed, or `None` when it is empty or `identity`.
fn non_identity_coding(coding: &str) -> Option<&str> {
    let coding = coding.trim();
    (!coding.is_empty() && !coding.eq_ignore_ascii_case("identity")).then_some(coding)
}

/// Whether `bytes` (after an optional BOM) is one complete, well-formed JSON
/// document under the governed scan budgets. Consulted only after `serde_json`
/// already refused the bytes, to tell "malformed" (forwarded: no parser reads a
/// call out of it) from "well-formed but beyond `serde_json`'s nesting or
/// numeric limits" (uninspectable: other parsers read it fine).
fn is_well_formed_json(bytes: &[u8]) -> bool {
    json_dup_keys::scan(strip_json_bom(bytes), &json_dup_keys::GOVERNED_JSON_LIMITS).is_ok()
}

/// Parse `body` as JSON only when it is within the inspectable size limit. A
/// leading UTF-8 BOM is stripped before the parse (`serde_json` rejects a
/// BOM-prefixed document), so a `\u{feff}`-prefixed Chat Completions response
/// cannot slip a denied tool call past the governor by making the parse fail.
fn parse_json_within_limit(body: &[u8]) -> Option<Value> {
    if body.is_empty() || body.len() > MAX_PARSE_BYTES {
        return None;
    }
    serde_json::from_slice(strip_json_bom(body)).ok()
}

/// Decompress a gateway-encoded response body (the same `gzip`/`br`/`zstd`
/// encodings the `compression` plugin produces), bounded by [`MAX_PARSE_BYTES`]
/// so a decompression bomb cannot blow up memory. Returns `None` for
/// unsupported encodings, decode errors, or output past the limit.
fn decompress_within_limit(encoding: &str, data: &[u8]) -> Option<Vec<u8>> {
    let coding = match encoding.trim().to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => "gzip",
        "br" => "br",
        "zstd" => "zstd",
        _ => return None,
    };
    super::charged_decode::decode_charged_content_coding_chain(
        &[coding.to_string()],
        data,
        super::utils::content_encoding::DecodeLimits {
            max_decoded_bytes: MAX_PARSE_BYTES,
            max_cumulative_bytes: MAX_PARSE_BYTES,
            max_codings: 1,
            max_amplification_ratio: 0,
        },
        crate::proxy::response_buffer_budget::BudgetRef::global(),
    )
    .ok()
}

fn redacted_approval_url(parsed: &Url) -> String {
    let mut redacted = parsed.clone();
    let _ = redacted.set_username("");
    let _ = redacted.set_password(None);
    redacted.set_path("/...");
    redacted.set_query(None);
    redacted.set_fragment(None);
    redacted.to_string()
}

/// Stable key for staging a preflighted redaction rewrite between buffered
/// governance and the response-body transform. Uses a digest so the map does
/// not retain a second copy of raw hostile arguments as the key. A fixed-width
/// name-length prefix keeps arbitrary JSON strings unambiguous (tool names and
/// arguments may both contain NUL or any other delimiter candidate).
fn redaction_memo_key(name: &str, raw_args: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(name.len().to_be_bytes());
    hasher.update(name.as_bytes());
    hasher.update(raw_args.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Replace each blocked-pattern match in a raw arguments string with the
/// rendered redaction placeholder. Apply every blocked-argument pattern while
/// checking each append before allocation, failing closed when the redacted
/// output would exceed [`MAX_PARSE_BYTES`]. Patterns that match empty input are
/// rejected at config load; the per-match zero-width check also catches
/// contextual assertions (for example `\b`) that can match an empty span only
/// beside non-empty input.
fn redact_arguments(
    args: &str,
    patterns: &[BlockedArgPattern],
    placeholder: &str,
) -> Result<(String, bool), ()> {
    if args.len() > MAX_PARSE_BYTES {
        return Err(());
    }
    let mut result = args.to_string();
    for pattern in patterns {
        // Defense in depth: config admission rejects patterns that match empty
        // input. Contextual assertions can still produce a zero-length match
        // only beside non-empty input, so reject those spans below as well.
        if pattern.regex.is_match("") {
            return Err(());
        }
        let rendered = render_redaction_placeholder(placeholder, &pattern.name)?;
        let mut matches = pattern.regex.find_iter(&result);
        let Some(first_match) = matches.next() else {
            continue;
        };
        let mut replaced = String::with_capacity(result.len());
        let mut cursor = 0;
        for matched in std::iter::once(first_match).chain(matches) {
            if matched.start() == matched.end() {
                return Err(());
            }
            push_redaction_bytes(&mut replaced, &result[cursor..matched.start()])?;
            push_redaction_bytes(&mut replaced, &rendered)?;
            cursor = matched.end();
        }
        push_redaction_bytes(&mut replaced, &result[cursor..])?;
        result = replaced;
    }
    let changed = result != args;
    Ok((result, changed))
}

/// Render `{name}` without allowing an unbounded intermediate allocation from
/// an operator-supplied pattern name.
fn render_redaction_placeholder(placeholder: &str, name: &str) -> Result<String, ()> {
    let mut rendered = String::with_capacity(placeholder.len());
    let mut cursor = 0;
    for (start, token) in placeholder.match_indices("{name}") {
        push_redaction_bytes(&mut rendered, &placeholder[cursor..start])?;
        push_redaction_bytes(&mut rendered, name)?;
        cursor = start + token.len();
    }
    push_redaction_bytes(&mut rendered, &placeholder[cursor..])?;
    Ok(rendered)
}

fn push_redaction_bytes(output: &mut String, value: &str) -> Result<(), ()> {
    let next_len = output.len().checked_add(value.len()).ok_or(())?;
    if next_len > MAX_PARSE_BYTES {
        return Err(());
    }
    output.push_str(value);
    Ok(())
}

/// Serialize a transformed JSON response without ever retaining more than the
/// inspectable body limit. `serde_json::to_vec` would allocate the complete
/// escaped representation before the caller could reject an oversized result.
/// Serialize the redacted response document under BOTH bounds: this plugin's
/// inspectable limit and the response's retained ceiling.
///
/// Both are enforced by the shared ceiling-bounded sink, so serialization stops
/// at the tighter of the two instead of materialising an oversized buffer that a
/// later check would reject (GHSA-pwcm-6rh8-f2gh).
fn serialize_json_bounded(value: &Value, retained_ceiling: usize) -> Result<Vec<u8>, ()> {
    crate::proxy::response_buffer_budget::bounded_json_vec(
        value,
        MAX_PARSE_BYTES.min(retained_ceiling),
    )
    .ok_or(())
}

/// Borrow the leading `max_bytes` bytes of `s`, snapped down to a char boundary
/// so the excerpt never splits a multi-byte character.
fn truncate_str(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn sha256_hex(input: &str) -> String {
    sha256_hex_bytes(input.as_bytes())
}

/// JSON-decoded views of a tool call's arguments for `blocked_arg_patterns`.
///
/// The raw arguments of the string-argument dialects are model-controlled JSON
/// source, so a regex over them can be evaded with JSON escapes the executing
/// runtime decodes (`"api\u005fkey"`, `"http:\/\/"`). Escapes need a backslash,
/// so the views are built only when the raw text contains one; otherwise the
/// decoded strings are verbatim substrings of the raw text and add nothing.
///
/// Two views: the canonical re-serialization of the parsed document (escapes
/// normalized, so structural regexes over member names still apply) and every
/// decoded string leaf, member names included (so a regex sees control
/// characters and quotes as the runtime does).
struct DecodedArgumentViews<'v> {
    canonical: Option<String>,
    leaves: Vec<&'v str>,
}

impl<'v> DecodedArgumentViews<'v> {
    fn empty() -> Self {
        Self {
            canonical: None,
            leaves: Vec::new(),
        }
    }

    fn new(raw: &str, parsed: Option<&'v Value>) -> Self {
        let Some(parsed) = parsed else {
            return Self::empty();
        };
        if !raw.contains('\\') {
            return Self::empty();
        }
        let canonical = parsed.to_string();
        Self {
            canonical: (canonical != raw).then_some(canonical),
            leaves: json_string_leaves(parsed),
        }
    }

    fn any_match(&self, regex: &Regex) -> bool {
        self.canonical
            .as_deref()
            .is_some_and(|canonical| regex.is_match(canonical))
            || self.leaves.iter().any(|leaf| regex.is_match(leaf))
    }

    fn is_empty(&self) -> bool {
        self.canonical.is_none() && self.leaves.is_empty()
    }
}

/// Every string in `value` — string values and object member names — in
/// document order, walked with an explicit stack.
fn json_string_leaves(value: &Value) -> Vec<&str> {
    let mut leaves = Vec::new();
    let mut stack = vec![value];
    while let Some(value) = stack.pop() {
        match value {
            Value::String(text) => leaves.push(text.as_str()),
            Value::Array(items) => stack.extend(items.iter().rev()),
            Value::Object(map) => {
                for (key, child) in map {
                    leaves.push(key.as_str());
                    stack.push(child);
                }
            }
            _ => {}
        }
    }
    leaves
}

/// Anchored `*`-only glob match for `tools` keys. `*` matches any run of
/// characters, including none and including `.`, `/`, and `_`: a deny glob such
/// as `*delete*` must not be escapable by the separator a tool name happens to
/// use. Leading and trailing literals are anchored; interior literals are
/// matched leftmost, which is exact for a `*`-only glob once both anchors are
/// stripped. Linear in the name length per literal segment.
fn tool_glob_matches(pattern: &str, name: &str) -> bool {
    let Some((prefix, after_first)) = pattern.split_once('*') else {
        return pattern == name;
    };
    let (interior, suffix) = after_first.rsplit_once('*').unwrap_or(("", after_first));
    let Some(rest) = name.strip_prefix(prefix) else {
        return false;
    };
    let Some(mut middle) = rest.strip_suffix(suffix) else {
        return false;
    };
    for literal in interior.split('*').filter(|literal| !literal.is_empty()) {
        let Some(position) = middle.find(literal) else {
            return false;
        };
        middle = &middle[position + literal.len()..];
    }
    true
}

/// Precedence among glob `tools` keys that match one name: more literal
/// (non-`*`) bytes first, then fewer wildcards, then the key's byte order. The
/// result is a total order, so the winning policy never depends on map
/// iteration order.
fn tool_glob_specificity_order(a: &str, b: &str) -> std::cmp::Ordering {
    let literal_bytes = |pattern: &str| pattern.bytes().filter(|byte| *byte != b'*').count();
    let wildcards = |pattern: &str| pattern.bytes().filter(|byte| *byte == b'*').count();
    literal_bytes(b)
        .cmp(&literal_bytes(a))
        .then_with(|| wildcards(a).cmp(&wildcards(b)))
        .then_with(|| a.cmp(b))
}

/// Whether `body` opens with a structurally valid AWS event-stream prelude:
/// a big-endian total length of at least the 16-byte minimum message, a
/// headers length that fits inside it, and the CRC32 of those eight bytes.
/// This recognises Bedrock streaming framing from the bytes, whatever the
/// `Content-Type` says.
fn opens_with_aws_event_stream_prelude(body: &[u8]) -> bool {
    const MIN_MESSAGE_LEN: u32 = 16;
    let Some(prelude) = body.get(..12) else {
        return false;
    };
    let total_len = u32::from_be_bytes([prelude[0], prelude[1], prelude[2], prelude[3]]);
    let headers_len = u32::from_be_bytes([prelude[4], prelude[5], prelude[6], prelude[7]]);
    let prelude_crc = u32::from_be_bytes([prelude[8], prelude[9], prelude[10], prelude[11]]);
    total_len >= MIN_MESSAGE_LEN
        && headers_len <= total_len - MIN_MESSAGE_LEN
        && crc32fast::hash(&prelude[..8]) == prelude_crc
}

/// Whether a body is binary: not valid UTF-8, or carrying a C0 control byte
/// other than tab, line feed and carriage return. JSON forbids raw C0
/// controls (they must be escaped), so neither a JSON reply nor SSE carrying
/// JSON contains one, while binary framing does (a Bedrock event-stream
/// prelude opens with a big-endian length). DEL (0x7F) is legal unescaped in
/// a JSON string and is not counted.
fn is_binary_body(body: &[u8]) -> bool {
    std::str::from_utf8(body).is_err()
        || body
            .iter()
            .any(|b| *b < 0x20 && !matches!(*b, b'\t' | b'\n' | b'\r'))
}

/// Whether a body is shaped like a Server-Sent Events stream: after an optional
/// UTF-8 BOM and leading whitespace/blank lines, the first non-empty line is a
/// syntactically valid SSE field or comment line. Printable ASCII colonless
/// extension fields are skipped until a later field provides positive SSE
/// evidence; standard `data`/`event`/`id`/`retry` fields are evidence even when
/// their value-separating `:` is omitted.
/// The same tightened check as [`sniff_stream_shape`], so live and buffered
/// classification agree: the SSE spec ignores unknown field names, and
/// legitimate extension/heartbeat preludes like `ping: 1` or the standard
/// `: ping` keepalive comment must not bypass the shape fallback.
/// The SSE-shape counterpart of [`looks_like_json`]: an upstream that omits
/// `Content-Type: text/event-stream` (or a `response_transformer` header rule
/// that relabels it, e.g. to `text/plain`) must not route a buffered SSE body
/// with governed tool-call deltas past `govern_buffered_sse` uninspected. A
/// JSON-opening body (`{`/`[`) is explicitly NOT SSE-shaped, so the two shape
/// checks stay disjoint; binary/control-byte starts are not SSE-shaped either.
fn looks_like_sse(body: &[u8]) -> bool {
    matches!(sniff_stream_shape(body), StreamSniff::Sse)
}

/// Unambiguous correlated identity hash of a governed response call. It hashes
/// the parts of the approval cache key — correlation fields (`context`, see
/// [`correlation_digest`]) plus name and raw args — so an approval-relevant
/// rewrite is evaluated under the new context instead of riding the old decision.
/// The risk is left out, because the name of a response call decides it.
fn correlated_call_identity_hash(context: &str, call: &ToolCall) -> String {
    sha256_hex(&json!([context, call.name.as_str(), call.raw_args.as_str()]).to_string())
}

/// Digest of the correlation fields that all calls of one response share.
fn correlation_digest(corr: &CorrelationMeta) -> String {
    sha256_hex(
        &json!([
            corr.consumer.as_deref(),
            corr.principal.as_ref(),
            corr.proxy.as_deref(),
            corr.model.as_deref(),
            corr.provider.as_deref(),
        ])
        .to_string(),
    )
}

/// Identity for a deterministic `redact_args` result. The request-scoped
/// instance ledger already provides isolation, and name/args are the only
/// inputs to redaction policy; approval-only correlation fields must not make
/// an already-redacted call look new after a model/provider-only rewrite.
fn deterministic_call_identity_hash(call: &ToolCall) -> String {
    sha256_hex(&json!([call.name.as_str(), call.raw_args.as_str()]).to_string())
}

/// Record pre-computed governed-call identity hashes (multiset counts) onto the
/// request context, replacing any previous record. Stored on the non-serialized
/// `ai_tool_governor_call_hashes` field (NOT `ctx.metadata`) so this arg-derived
/// identity ledger never reaches transaction logs, while remaining readable to
/// this exact plugin instance's own later hooks (the `on_final_response_body`
/// re-check).
fn record_governed_identities(ctx: &mut RequestContext, instance_id: u64, identities: &[String]) {
    if identities.is_empty() {
        return;
    }
    let counts = ctx
        .plugin_state_mut()
        .ai_tool_governor_call_hashes
        .entry(instance_id)
        .or_default();
    counts.clear();
    for hash in identities {
        *counts.entry(hash.clone()).or_insert(0) += 1;
    }
}

/// Read the recorded governed-call identity counts from the request context.
fn governed_call_counts(ctx: &RequestContext, instance_id: u64) -> HashMap<String, usize> {
    ctx.plugin_state()
        .and_then(|state| state.ai_tool_governor_call_hashes.get(&instance_id))
        .cloned()
        .unwrap_or_default()
}

fn sha256_hex_bytes(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

// ---------------------------------------------------------------------------
// Config parsing
// ---------------------------------------------------------------------------

/// Keep runtime admission as strict as the OpenAPI fixed-shape objects. Runs
/// before ordinary type/value parsing (and before the `enabled: false`
/// short-circuit) so a valid sibling field can never mask a misspelled
/// enforcement control. The free-form `tools` name map and arbitrary
/// `json_schema` document contents are intentionally not closed.
fn validate_config_keys(config: &serde_json::Map<String, Value>) -> Result<(), String> {
    reject_unknown_keys(
        config,
        "config",
        AI_TOOL_GOVERNOR_CONFIG_KEYS,
        "ai_tool_governor: `config`: ",
    )?;

    if let Some(object) = config.get("inspect").and_then(Value::as_object) {
        reject_unknown_keys(
            object,
            "config.inspect",
            AI_TOOL_GOVERNOR_INSPECT_KEYS,
            "ai_tool_governor: `config.inspect`: ",
        )?;
    }

    if let Some(tools) = config.get("tools").and_then(Value::as_object) {
        for (tool_name, spec) in tools {
            let Some(object) = spec.as_object() else {
                continue;
            };
            let tool_path = format!("config.tools.{tool_name}");
            reject_unknown_keys(
                object,
                &tool_path,
                AI_TOOL_GOVERNOR_TOOL_POLICY_KEYS,
                "ai_tool_governor: `config.tools`: ",
            )?;
            if let Some(patterns) = object.get("blocked_arg_patterns").and_then(Value::as_array) {
                for (idx, entry) in patterns.iter().enumerate() {
                    if let Some(entry_obj) = entry.as_object() {
                        reject_unknown_keys(
                            entry_obj,
                            &format!("{tool_path}.blocked_arg_patterns[{idx}]"),
                            AI_TOOL_GOVERNOR_BLOCKED_PATTERN_KEYS,
                            &format!(
                                "ai_tool_governor: `config.tools.*.blocked_arg_patterns[{idx}]`: "
                            ),
                        )?;
                    }
                }
            }
            // `json_schema` remains an intentionally open JSON Schema document.
        }
    }

    if let Some(object) = config.get("approval").and_then(Value::as_object) {
        reject_unknown_keys(
            object,
            "config.approval",
            AI_TOOL_GOVERNOR_APPROVAL_KEYS,
            "ai_tool_governor: `config.approval`: ",
        )?;
    }
    if let Some(object) = config.get("response").and_then(Value::as_object) {
        reject_unknown_keys(
            object,
            "config.response",
            AI_TOOL_GOVERNOR_RESPONSE_KEYS,
            "ai_tool_governor: `config.response`: ",
        )?;
    }
    if let Some(object) = config.get("observability").and_then(Value::as_object) {
        reject_unknown_keys(
            object,
            "config.observability",
            AI_TOOL_GOVERNOR_OBSERVABILITY_KEYS,
            "ai_tool_governor: `config.observability`: ",
        )?;
    }

    Ok(())
}

fn parse_inspect(config: &Value) -> Result<InspectConfig, String> {
    let inspect = config.get("inspect");
    if let Some(inspect) = inspect
        && !inspect.is_object()
    {
        return Err("ai_tool_governor: `inspect` must be an object".to_string());
    }
    // Unknown keys were already refused by `validate_config_keys`.
    let get = |key: &'static str, default: bool| -> Result<bool, String> {
        match inspect.and_then(|i| i.get(key)) {
            None => Ok(default),
            Some(v) => v
                .as_bool()
                .ok_or_else(|| format!("ai_tool_governor: `inspect.{key}` must be a boolean")),
        }
    };
    Ok(InspectConfig {
        request_tool_definitions: get("request_tool_definitions", false)?,
        response_tool_calls: get("response_tool_calls", true)?,
        streaming_response_tool_calls: get("streaming_response_tool_calls", false)?,
        mcp_tool_calls: get("mcp_tool_calls", false)?,
        a2a_methods: get("a2a_methods", false)?,
    })
}

fn parse_tool_policy(name: &str, spec: &Value) -> Result<ToolPolicy, String> {
    let obj = spec
        .as_object()
        .ok_or_else(|| format!("ai_tool_governor: tool {name:?} policy must be an object"))?;
    // Unknown keys (here and in `blocked_arg_patterns[]`) were already refused
    // by `validate_config_keys`.

    // A present-but-non-string `action` is a wrong TYPE, not an omission
    // (issue #5395). Reporting it as missing sends an operator hunting for a
    // key that is right there in the document; name the kind instead, matching
    // the `risk` / `approval.fail_on_error` diagnostics below.
    let spelled_action = match obj.get("action") {
        None => {
            return Err(format!(
                "ai_tool_governor: tool {name:?} is missing required `action`"
            ));
        }
        Some(value) => value.as_str().ok_or_else(|| {
            let kind = json_kind(value);
            format!(
                "ai_tool_governor: tool {name:?} `action` must be a string (expected `allow`, `deny`, `redact_args`, `require_approval`, or `dry_run`), got {kind}"
            )
        })?,
    };
    let action = match spelled_action {
        "allow" => ToolAction::Allow,
        "deny" => ToolAction::Deny,
        "redact_args" => ToolAction::RedactArgs,
        "require_approval" => ToolAction::RequireApproval,
        "dry_run" => ToolAction::DryRun,
        other => {
            return Err(format!(
                "ai_tool_governor: tool {name:?} has invalid `action` {other:?} (expected `allow`, `deny`, `redact_args`, `require_approval`, or `dry_run`)"
            ));
        }
    };

    // A present `risk` must be a string before enum matching. A number,
    // boolean, `null`, array, or object is an operator mistake, not an
    // omission, and must never fall through to the `low` default.
    let risk = match obj.get("risk") {
        None => RiskLevel::Low,
        Some(value) => {
            let spelled = value.as_str().ok_or_else(|| {
                let kind = json_kind(value);
                format!(
                    "ai_tool_governor: tool {name:?} `risk` must be a string (expected `low`, `medium`, `high`, or `critical`), got {kind}"
                )
            })?;
            match spelled {
                "low" => RiskLevel::Low,
                "medium" => RiskLevel::Medium,
                "high" => RiskLevel::High,
                "critical" => RiskLevel::Critical,
                other => {
                    return Err(format!(
                        "ai_tool_governor: tool {name:?} has invalid `risk` {other:?} (expected `low`, `medium`, `high`, or `critical`)"
                    ));
                }
            }
        }
    };

    let max_arg_bytes = match obj.get("max_arg_bytes") {
        None => None,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                format!(
                    "ai_tool_governor: tool {name:?} `max_arg_bytes` must be a non-negative integer"
                )
            })?;
            Some(usize::try_from(n).map_err(|_| {
                format!("ai_tool_governor: tool {name:?} `max_arg_bytes` is too large")
            })?)
        }
    };

    let mut required_args = Vec::new();
    if let Some(v) = obj.get("required_args") {
        let arr = v.as_array().ok_or_else(|| {
            format!("ai_tool_governor: tool {name:?} `required_args` must be an array of strings")
        })?;
        for (idx, entry) in arr.iter().enumerate() {
            let s = entry.as_str().ok_or_else(|| {
                format!("ai_tool_governor: tool {name:?} `required_args[{idx}]` must be a string")
            })?;
            if s.is_empty() {
                return Err(format!(
                    "ai_tool_governor: tool {name:?} `required_args[{idx}]` must not be empty"
                ));
            }
            required_args.push(s.to_string());
        }
    }

    let mut blocked_arg_patterns = Vec::new();
    if let Some(v) = obj.get("blocked_arg_patterns") {
        let arr = v.as_array().ok_or_else(|| {
            format!("ai_tool_governor: tool {name:?} `blocked_arg_patterns` must be an array")
        })?;
        if arr.len() > MAX_BLOCKED_ARG_PATTERNS {
            return Err(format!(
                "ai_tool_governor: tool {name:?} `blocked_arg_patterns` must have at most {MAX_BLOCKED_ARG_PATTERNS} entries"
            ));
        }
        for (idx, entry) in arr.iter().enumerate() {
            let entry_obj = entry.as_object().ok_or_else(|| {
                format!(
                    "ai_tool_governor: tool {name:?} `blocked_arg_patterns[{idx}]` must be an object"
                )
            })?;
            let pattern_name = entry_obj
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    format!(
                        "ai_tool_governor: tool {name:?} `blocked_arg_patterns[{idx}].name` is required"
                    )
                })?;
            if pattern_name.len() > MAX_BLOCKED_ARG_PATTERN_NAME_BYTES {
                return Err(format!(
                    "ai_tool_governor: tool {name:?} `blocked_arg_patterns[{idx}].name` must be <= {MAX_BLOCKED_ARG_PATTERN_NAME_BYTES} UTF-8 bytes"
                ));
            }
            let regex_str = entry_obj
                .get("regex")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    format!(
                        "ai_tool_governor: tool {name:?} `blocked_arg_patterns[{idx}].regex` is required"
                    )
                })?;
            let regex = config_pattern::compile(regex_str).map_err(|_| {
                format!(
                    "ai_tool_governor: tool {name:?} `blocked_arg_patterns[{idx}]` invalid regex or complexity limit exceeded"
                )
            })?;
            // Zero-width matches let `replace_all` insert the placeholder at
            // every position and amplify a bounded argument into gigabytes.
            if regex.is_match("") {
                return Err(format!(
                    "ai_tool_governor: tool {name:?} `blocked_arg_patterns[{idx}].regex` must not match the empty string (zero-width redaction is rejected)"
                ));
            }
            blocked_arg_patterns.push(BlockedArgPattern {
                name: pattern_name.to_string(),
                regex,
            });
        }
    }
    if action == ToolAction::RedactArgs && blocked_arg_patterns.is_empty() {
        return Err(format!(
            "ai_tool_governor: tool {name:?} action `redact_args` requires at least one `blocked_arg_patterns` entry"
        ));
    }

    let json_schema = match obj.get("json_schema") {
        None => None,
        Some(schema) => {
            if !schema.is_object() {
                return Err(format!(
                    "ai_tool_governor: tool {name:?} `json_schema` must be an object"
                ));
            }
            Some(
                config_pattern::build_schema_validator(jsonschema::options(), schema).map_err(
                    |_| {
                        format!(
                            "ai_tool_governor: tool {name:?} `json_schema` is not a valid JSON Schema"
                        )
                    },
                )?,
            )
        }
    };

    let callers = CallerScope {
        allowed_consumers: parse_caller_scope_list(name, obj, "allowed_consumers")?,
        denied_consumers: parse_caller_scope_list(name, obj, "denied_consumers")?,
        allowed_groups: parse_caller_scope_list(name, obj, "allowed_groups")?,
        denied_groups: parse_caller_scope_list(name, obj, "denied_groups")?,
    };

    Ok(ToolPolicy {
        action,
        risk,
        max_arg_bytes,
        required_args,
        blocked_arg_patterns,
        json_schema,
        callers,
    })
}

/// Parse one optional per-tool identity list (`allowed_consumers`, …): an
/// array of non-empty, bounded strings. Entries are never echoed back.
fn parse_caller_scope_list(
    tool: &str,
    obj: &serde_json::Map<String, Value>,
    field: &'static str,
) -> Result<HashSet<String>, String> {
    let Some(value) = obj.get(field) else {
        return Ok(HashSet::new());
    };
    let entries = value.as_array().ok_or_else(|| {
        format!("ai_tool_governor: tool {tool:?} `{field}` must be an array of strings")
    })?;
    if entries.is_empty() {
        return Err(format!(
            "ai_tool_governor: tool {tool:?} `{field}` must not be empty (omit it instead)"
        ));
    }
    if entries.len() > MAX_CALLER_SCOPE_ENTRIES {
        return Err(format!(
            "ai_tool_governor: tool {tool:?} `{field}` must have at most {MAX_CALLER_SCOPE_ENTRIES} entries"
        ));
    }
    let mut out = HashSet::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        let entry = entry.as_str().ok_or_else(|| {
            format!("ai_tool_governor: tool {tool:?} `{field}[{idx}]` must be a string")
        })?;
        if entry.is_empty() || entry.len() > MAX_CALLER_SCOPE_ENTRY_BYTES {
            return Err(format!(
                "ai_tool_governor: tool {tool:?} `{field}[{idx}]` must be 1-{MAX_CALLER_SCOPE_ENTRY_BYTES} UTF-8 bytes"
            ));
        }
        out.insert(entry.to_string());
    }
    Ok(out)
}

fn parse_approval(
    config: &Value,
    backend_allow_ips: &crate::config::BackendEgressPolicy,
) -> Result<Option<ApprovalConfig>, String> {
    let Some(approval) = config.get("approval") else {
        return Ok(None);
    };
    let obj = approval
        .as_object()
        .ok_or_else(|| "ai_tool_governor: `approval` must be an object".to_string())?;
    // Unknown keys were already refused by `validate_config_keys`.

    // As with `tools.<name>.action`, distinguish an absent key from a present
    // wrong-typed or empty one (issue #5395): all three used to report the key
    // as required, which is wrong for the two cases where it is supplied.
    let Some(endpoint_value) = obj.get("endpoint_url") else {
        return Err("ai_tool_governor: `approval.endpoint_url` is required".to_string());
    };
    let endpoint_url = endpoint_value.as_str().ok_or_else(|| {
        let kind = json_kind(endpoint_value);
        format!("ai_tool_governor: `approval.endpoint_url` must be a string, got {kind}")
    })?;
    if endpoint_url.is_empty() {
        return Err("ai_tool_governor: `approval.endpoint_url` must not be empty".to_string());
    }

    let parsed = url::Url::parse(endpoint_url)
        .map_err(|_| "ai_tool_governor: `approval.endpoint_url` is not a valid URL".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(
            "ai_tool_governor: `approval.endpoint_url` must be an http/https URL".to_string(),
        );
    }
    crate::plugins::utils::log_helpers::screen_url_host_egress(
        "ai_tool_governor",
        "approval.endpoint_url",
        &parsed,
        backend_allow_ips,
    )?;
    let hostname = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| {
            "ai_tool_governor: `approval.endpoint_url` must have a hostname".to_string()
        })?
        .to_string();

    let timeout_ms = match obj.get("timeout_ms") {
        None => DEFAULT_APPROVAL_TIMEOUT_MS,
        Some(v) => {
            let n = v.as_u64().filter(|n| *n > 0).ok_or_else(|| {
                "ai_tool_governor: `approval.timeout_ms` must be a positive integer".to_string()
            })?;
            if n > MAX_APPROVAL_TIMEOUT_MS {
                return Err(format!(
                    "ai_tool_governor: `approval.timeout_ms` must be <= {MAX_APPROVAL_TIMEOUT_MS}"
                ));
            }
            n
        }
    };

    let cache_ttl_seconds = match obj.get("cache_ttl_seconds") {
        None => DEFAULT_APPROVAL_CACHE_TTL_S,
        Some(v) => v.as_u64().ok_or_else(|| {
            "ai_tool_governor: `approval.cache_ttl_seconds` must be a non-negative integer"
                .to_string()
        })?,
    };
    if cache_ttl_seconds > MAX_APPROVAL_CACHE_TTL_S {
        return Err(format!(
            "ai_tool_governor: `approval.cache_ttl_seconds` must be <= {MAX_APPROVAL_CACHE_TTL_S}"
        ));
    }

    // As with `tools.<name>.risk`, a present non-string value is a mistake and
    // must not silently resolve to the fail-closed `reject` default.
    let fail_on_error = match obj.get("fail_on_error") {
        None => FailOnError::Reject,
        Some(value) => {
            let spelled = value.as_str().ok_or_else(|| {
                let kind = json_kind(value);
                format!(
                    "ai_tool_governor: `approval.fail_on_error` must be a string (expected `reject`, `warn`, or `allow`), got {kind}"
                )
            })?;
            match spelled {
                "reject" => FailOnError::Reject,
                "warn" => FailOnError::Warn,
                "allow" => FailOnError::Allow,
                other => {
                    return Err(format!(
                        "ai_tool_governor: `approval.fail_on_error` must be one of `reject`, `warn`, or `allow`, got {other:?}"
                    ));
                }
            }
        }
    };

    let include_arguments = match obj.get("include_arguments") {
        None => false,
        Some(v) => v.as_bool().ok_or_else(|| {
            "ai_tool_governor: `approval.include_arguments` must be a boolean".to_string()
        })?,
    };

    // The approval verdict is an authorization decision, and the request can
    // carry a credential (`headers`) and raw arguments (`include_arguments`).
    // Cleartext is therefore admitted without an opt-in only to a loopback IP
    // literal (a co-located sidecar); a MITM elsewhere could forge `allow`.
    let allow_plaintext = match obj.get("allow_plaintext") {
        None => false,
        Some(v) => v.as_bool().ok_or_else(|| {
            "ai_tool_governor: `approval.allow_plaintext` must be a boolean".to_string()
        })?,
    };
    if parsed.scheme() == "http"
        && !allow_plaintext
        && !is_loopback_ip_literal_endpoint(&without_url_userinfo(endpoint_url), parsed.host())
    {
        return Err(
            "ai_tool_governor: `approval.endpoint_url` uses `http://` to a host that is not a loopback IP literal, which is rejected by default; use `https://` or set `approval.allow_plaintext: true`"
                .to_string(),
        );
    }

    let headers = parse_approval_headers(obj)?;

    Ok(Some(ApprovalConfig {
        endpoint_url: endpoint_url.to_string(),
        redacted_endpoint_url: redacted_approval_url(&parsed),
        hostname,
        timeout: Duration::from_millis(timeout_ms),
        cache_ttl: Duration::from_secs(cache_ttl_seconds),
        fail_on_error,
        include_arguments,
        headers,
        resolved_headers: tokio::sync::OnceCell::new(),
    }))
}

/// `endpoint` with any URL userinfo (`user:pass@`) removed from its authority,
/// so the loopback-literal check reads the host itself. The WHATWG parser ends
/// userinfo at the LAST `@` of the authority, and so does this.
fn without_url_userinfo(endpoint: &str) -> Cow<'_, str> {
    let Some(scheme_end) = endpoint.find("://").map(|index| index + 3) else {
        return Cow::Borrowed(endpoint);
    };
    let rest = &endpoint[scheme_end..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let Some(at) = rest[..authority_end].rfind('@') else {
        return Cow::Borrowed(endpoint);
    };
    Cow::Owned(format!("{}{}", &endpoint[..scheme_end], &rest[at + 1..]))
}

/// Parse `approval.headers`: header name → literal value, or a whole-value
/// `${FERRUM_PLUGIN_SECRET_<NAME>}` reference resolved at the first approval
/// call. Values are never echoed in diagnostics.
fn parse_approval_headers(
    obj: &serde_json::Map<String, Value>,
) -> Result<Vec<ApprovalHeader>, String> {
    let Some(value) = obj.get("headers") else {
        return Ok(Vec::new());
    };
    let map = value
        .as_object()
        .ok_or_else(|| format!("{APPROVAL_HEADERS_FIELD} must be an object"))?;
    if map.len() > MAX_APPROVAL_HEADERS {
        return Err(format!(
            "{APPROVAL_HEADERS_FIELD} must have at most {MAX_APPROVAL_HEADERS} entries"
        ));
    }
    let mut seen: HashSet<reqwest::header::HeaderName> = HashSet::with_capacity(map.len());
    let mut headers = Vec::with_capacity(map.len());
    for (key, value) in map {
        let raw = value
            .as_str()
            .ok_or_else(|| format!("{APPROVAL_HEADERS_FIELD} entry {key:?} must be a string"))?;
        let name = reqwest::header::HeaderName::from_bytes(key.as_bytes()).map_err(|_| {
            format!("{APPROVAL_HEADERS_FIELD} name {key:?} is not a valid HTTP header name")
        })?;
        if RESERVED_APPROVAL_HEADERS.contains(&name.as_str())
            || crate::proxy::hop_limit::is_proxy_hops_header(key)
        {
            return Err(format!(
                "{APPROVAL_HEADERS_FIELD} must not set {:?}; the gateway owns that header on the approval request",
                name.as_str()
            ));
        }
        if !seen.insert(name.clone()) {
            return Err(format!(
                "{APPROVAL_HEADERS_FIELD} names {:?} more than once (header names are case-insensitive)",
                name.as_str()
            ));
        }
        if raw.is_empty() || raw.len() > MAX_APPROVAL_HEADER_VALUE_BYTES {
            return Err(format!(
                "{APPROVAL_HEADERS_FIELD} value for {key:?} must be 1-{MAX_APPROVAL_HEADER_VALUE_BYTES} UTF-8 bytes"
            ));
        }
        let value = match raw
            .strip_prefix("${")
            .and_then(|rest| rest.strip_suffix('}'))
        {
            Some(env_name) => {
                validate_plugin_secret_env_name(APPROVAL_HEADERS_FIELD, env_name)?;
                ApprovalHeaderValue::SecretEnv(env_name.to_string())
            }
            None => {
                let mut value = crate::util::http_headers::header_value_from_text(raw).map_err(|_| {
                    format!("{APPROVAL_HEADERS_FIELD} value for {key:?} is not a valid HTTP header value")
                })?;
                value.set_sensitive(true);
                ApprovalHeaderValue::Literal(value)
            }
        };
        headers.push(ApprovalHeader { name, value });
    }
    Ok(headers)
}

fn parse_response(config: &Value) -> Result<ResponseConfig, String> {
    let response = config.get("response");
    if let Some(response) = response
        && !response.is_object()
    {
        return Err("ai_tool_governor: `response` must be an object".to_string());
    }
    // Unknown keys were already refused by `validate_config_keys`.

    let deny_status_code = match response.and_then(|r| r.get("deny_status_code")) {
        None => DEFAULT_DENY_STATUS,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                "ai_tool_governor: `response.deny_status_code` must be an integer".to_string()
            })?;
            if !(400..=599).contains(&n) {
                return Err(
                    "ai_tool_governor: `response.deny_status_code` must be an HTTP error status (400-599)"
                        .to_string(),
                );
            }
            n as u16
        }
    };

    let redaction_placeholder = response
        .and_then(|r| r.get("redaction_placeholder"))
        .map(|v| {
            v.as_str().map(str::to_string).ok_or_else(|| {
                "ai_tool_governor: `response.redaction_placeholder` must be a string".to_string()
            })
        })
        .transpose()?
        .unwrap_or_else(|| DEFAULT_REDACTION_PLACEHOLDER.to_string());
    if redaction_placeholder.len() > MAX_REDACTION_PLACEHOLDER_BYTES {
        return Err(format!(
            "ai_tool_governor: `response.redaction_placeholder` must be <= {MAX_REDACTION_PLACEHOLDER_BYTES} UTF-8 bytes"
        ));
    }

    let streaming_deny_event = match response.and_then(|r| r.get("streaming_deny_event")) {
        None => true,
        Some(v) => v.as_bool().ok_or_else(|| {
            "ai_tool_governor: `response.streaming_deny_event` must be a boolean".to_string()
        })?,
    };

    Ok(ResponseConfig {
        deny_status_code,
        redaction_placeholder,
        streaming_deny_event,
    })
}

fn parse_observability(config: &Value) -> Result<ObservabilityConfig, String> {
    let obs = config.get("observability");
    if let Some(obs) = obs
        && !obs.is_object()
    {
        return Err("ai_tool_governor: `observability` must be an object".to_string());
    }
    // Unknown keys were already refused by `validate_config_keys`.

    let emit_metadata = match obs.and_then(|o| o.get("emit_metadata")) {
        None => true,
        Some(v) => v.as_bool().ok_or_else(|| {
            "ai_tool_governor: `observability.emit_metadata` must be a boolean".to_string()
        })?,
    };
    let hash_arguments = match obs.and_then(|o| o.get("hash_arguments")) {
        None => true,
        Some(v) => v.as_bool().ok_or_else(|| {
            "ai_tool_governor: `observability.hash_arguments` must be a boolean".to_string()
        })?,
    };
    let max_argument_log_bytes = match obs.and_then(|o| o.get("max_argument_log_bytes")) {
        None => 0,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                "ai_tool_governor: `observability.max_argument_log_bytes` must be a non-negative integer"
                    .to_string()
            })?;
            usize::try_from(n).map_err(|_| {
                "ai_tool_governor: `observability.max_argument_log_bytes` is too large".to_string()
            })?
        }
    };

    Ok(ObservabilityConfig {
        emit_metadata,
        hash_arguments,
        max_argument_log_bytes,
    })
}

// ---------------------------------------------------------------------------
// Small config accessors
// ---------------------------------------------------------------------------

/// Fixed JSON kind name for admission diagnostics. Only the kind is named — a
/// rejected configuration value is never echoed into the error text.
fn json_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

fn optional_string<'a>(config: &'a Value, field: &'static str) -> Result<Option<&'a str>, String> {
    match config.get(field) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .ok_or_else(|| format!("ai_tool_governor: `{field}` must be a string")),
    }
}

fn optional_bool(config: &Value, field: &'static str) -> Result<Option<bool>, String> {
    match config.get(field) {
        None => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| format!("ai_tool_governor: `{field}` must be a boolean")),
    }
}

fn optional_object<'a>(
    config: &'a Value,
    field: &'static str,
) -> Result<Option<&'a serde_json::Map<String, Value>>, String> {
    match config.get(field) {
        None => Ok(None),
        Some(v) => v
            .as_object()
            .map(Some)
            .ok_or_else(|| format!("ai_tool_governor: `{field}` must be an object")),
    }
}
