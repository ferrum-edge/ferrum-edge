//! AI Prompt Shield Plugin
//!
//! Scans AI/LLM request bodies for PII (personally identifiable information)
//! patterns and either rejects the request, redacts the PII, or logs a warning.
//!
//! Built-in patterns: SSN, credit card, email, US phone, API keys, AWS keys,
//! IPv4 addresses, and IBAN. Custom regex patterns can be added via config.
//!
//! ## Inspection scope
//!
//! The shield inspects bare JSON AI request bodies on the HTTP protocol view
//! only (`HTTP_ONLY_PROTOCOLS`). Native gRPC is intentionally unsupported:
//! there is no bounded, schema-aware frame/protobuf prompt contract, so the
//! plugin is not registered for `ProxyProtocol::Grpc` and must not be treated
//! as a fail-closed control for unary or streaming native gRPC traffic.
//!
//! gRPC-Web still rides the composed HTTP/gRPC-Web view. When a `grpc_web`
//! instance translated the request, its label is native gRPC and ordinary scan
//! modes skip the framed body. Under an UNTRANSLATED gRPC-Web label, ordinary
//! modes sniff the body like any other non-JSON label, so a bare JSON prompt
//! labelled `application/grpc-web+json` is inspected, while genuine frames
//! (binary or base64) pass (see `is_opaque_grpc_web_framing` for the exact
//! exemption). Labels are recognized by the proxy's own
//! delimiter-aware classifiers, so a lookalike such as
//! `application/grpc-webhook+json` is ordinary JSON. In `mcp_arguments` mode,
//! `+json` gRPC-Web media types are in scope only when the body is bare JSON.
//! Framed payloads fail JSON parsing and pass uninspected unless they look
//! like a JSON document that could carry a `tools/call` (see "MCP tool
//! arguments"); `mcp_gateway` refuses frames.
//!
//! ## Request scope in the ordinary modes
//!
//! `content` and `all` select every `POST`, `PUT`, and `PATCH` without a
//! native gRPC label (`mcp_arguments` keeps `POST`); the `Content-Type` decides only
//! HOW the body is treated, never WHETHER it is looked at, because a client can
//! omit or relabel that header while an upstream decodes the body as JSON
//! anyway:
//!
//! * a JSON media type (`application/json`, `+json`) is **declared JSON**: a
//!   body the shield cannot read as UTF-8 JSON — non-UTF-8 bytes, a strict
//!   parse failure, or a non-UTF-8 `charset` declaration — is refused by
//!   `reject` / `redact` and recorded by `warn` (a lenient upstream decoder may
//!   read content the shield never inspected);
//! * no `Content-Type`, or any other media type, is **sniffed**: the body is
//!   held to exactly the declared-JSON rules whenever it may be a JSON document
//!   (see `may_be_json_document`), and anything else (a binary upload, plain
//!   text) is left alone. Enforcing actions claim an encoded sniffed body so
//!   the representation gate decodes it before that decision.
//!
//! ## The final backend-visible body is authoritative
//!
//! `before_proxy` is not the last word on the bytes a backend receives: every
//! `transform_request_body` hook — a `request_transformer` body rule, a
//! header-to-body overlay, a custom body plugin — runs afterwards and can put
//! content back that the shield already decided about, and a header rewrite can
//! bring a request into scope the early hook skipped. `on_final_request_body`
//! therefore decides scope again from the FINAL headers and runs the same
//! detection over the exact dispatched representation. Reject and warn
//! re-decide there; redact fails the request closed, because that hook can
//! refuse a request but cannot rewrite wire bytes. A rejection there precedes
//! backend dispatch and finalized-request egress.
//!
//! Reject/redact instances additionally claim the finalized representation
//! (`Plugin::enforces_final_request_body_policy`), so the shared request
//! representation gate reduces a content coding to plaintext before this hook
//! reads it, or fails the request closed when it cannot.
//!
//! ## Compressed request bodies
//!
//! With the `compression` plugin's `decompress_request` enabled, request
//! decoding runs in the shared pre-`before_proxy` normalization phase: the
//! encoding header is gone by the time this plugin runs, so an ordinary
//! compressed request is scanned — and, in redact mode, rewritten — exactly
//! like a plaintext one. That is the configured path.
//!
//! A body that still carries a non-identity `Content-Encoding` when
//! `before_proxy` runs cannot be parsed there. The shield marks it for deferred
//! inspection and decides it in `on_final_request_body` instead, after request
//! transforms. Reject policy is enforced there, warn policy records its event
//! there, and redact policy fails closed when PII is present, because the
//! final-body hook cannot safely rewrite the wire body. If nothing reduced the
//! body to plaintext, enforcing actions reject the uninspectable request instead
//! of silently forwarding it.
//!
//! ## MCP tool arguments
//!
//! `scan_fields: mcp_arguments` scans only the `params.arguments` of each MCP
//! JSON-RPC `tools/call` request — a singleton or every `tools/call` member of
//! a batch — and nothing else in the envelope (issue #5908). Recognition is
//! shared with `mcp_gateway` (`utils::mcp_jsonrpc`), so the shield accepts the
//! same request media types the gateway does, including a request with no
//! `Content-Type`. In every scan mode, a body with duplicate member names is
//! refused by enforcing actions (and recorded by `warn`) instead of being read
//! one way here and another way by the upstream that consumes it. `+json` gRPC-Web media types are accepted
//! only for bare JSON bodies (`mcp_gateway` refuses framed payloads).
//!
//! A body the whole-document JSON parse refuses passes uninspected only when it
//! is not recognizable as a JSON document that could carry a `tools/call` (an
//! empty bridged body, a REST body, base64 `grpc-web-text`, malformed JSON
//! naming no call): it has no byte-order mark, no NUL byte ahead of a
//! JSON-shaped first character (`{`, `[`, `/`, `#` — UTF-16 / UTF-32 JSON),
//! its first byte after ASCII whitespace is not `/`, `#`, or a non-ASCII
//! character, and it either does not open with `{` or `[` or contains neither
//! the literal `tools/call` nor a JSON escape. Anything else may still be
//! executed: `mcp_gateway` admits batch members one at a time, each with its own parser recursion budget, so a
//! batch can exceed the whole-document limit while every member is admitted
//! (GHSA-f2jp-59r9-fp64), and a lenient upstream decoder accepts a BOM,
//! UTF-16 / UTF-32, `NaN`, comments, or trailing commas that serde refuses.
//! Such a body is refused with `400`
//! (`ai_shield_rejected=jsonrpc_request_unparseable`) by `reject` and `redact`,
//! and recorded as `ai_shield_warnings=jsonrpc_request_unparseable` by `warn`;
//! a non-UTF-8 body is treated the same way. `before_proxy` and
//! `on_final_request_body` decide the same bytes the same way, except that a
//! non-UTF-8 body is first seen by the final hook (the proxy publishes no UTF-8
//! view for `before_proxy` to inspect, so it decided nothing about it).
//! Configure `mcp_arguments` on MCP routes only.
//!
//! The body is read as UTF-8, so an in-scope request whose `Content-Type`
//! declares any other `charset` (UTF-7 is plain ASCII and still parses) is
//! refused with `400` (`ai_shield_rejected=unsupported_charset`) by `reject`
//! and `redact` before any parse, and recorded as
//! `ai_shield_warnings=unsupported_charset` by `warn` (GHSA-4f9m-cfqg-fhx9).
//! Both hooks apply the same rule to the same `Content-Type`.
//!
//! Redaction rewrites argument values in place; an OpenAPI bridge call carries
//! the redacted arguments into its REST request or is refused by the gateway,
//! never forwarded with the originals.
//!
//! ## Bounded redaction output
//!
//! Redaction replaces each match with a configured placeholder, which can be
//! longer than the value it removes. Rewriting is therefore charged against an
//! aggregate per-request growth budget and stops before allocating past it;
//! `custom_patterns` that match the empty string are refused at construction so
//! a zero-width rule cannot amplify at every position.
//!
//! ## Bounded match iteration
//!
//! Enumerating every match of a regex can cost quadratic time even though each
//! single search is linear: a pattern such as `.*[^A-Z]|[A-Z]` scans to the end
//! of the haystack before reporting each one-byte match. A custom pattern whose
//! longest match is unbounded (or long) is therefore charged, per match walk, an
//! upper bound of the bytes each search could have scanned, against an
//! allowance proportional to the haystack (see [`BoundedMatches`]). Exhausting
//! it fails closed: redaction refuses the request with `413`, and a detection
//! walk treats the pattern as matched.

use async_trait::async_trait;
use regex::{Regex, RegexSet};
use serde_json::Value;
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::debug;

use crate::plugins::utils::log_sampling::warn_sampled;
use crate::proxy::backend_dispatch::is_native_grpc_content_type;

use super::utils::body_transform::{is_framed_grpc_content_type, is_json_content_type};
use super::utils::mcp_jsonrpc;
use super::{Plugin, PluginResult, RequestContext};

/// JSON object keys that are structural metadata (model names, IDs, roles,
/// etc.) and must never be redacted, even in `ScanMode::All`. Protects
/// values that may incidentally match PII regexes.
const STRUCTURAL_KEYS: &[&str] = &[
    "model",
    "id",
    "object",
    "role",
    "type",
    "created",
    "stream",
    "tool_call_id",
];

/// Top-level numeric/scalar LLM request parameters an operator legitimately
/// sends. Numeric values for these keys are tuning knobs, not user content, so
/// a number that incidentally matches a PII regex (for example a 9-digit
/// `seed`) is preserved. String values under these keys remain
/// attacker-controlled content and must still be redacted.
const NUMERIC_LLM_PARAMETER_KEYS: &[&str] = &[
    "temperature",
    "top_p",
    "top_k",
    "max_tokens",
    "max_output_tokens",
    "max_completion_tokens",
    "seed",
    "n",
    "best_of",
    "logprobs",
    "top_logprobs",
    "frequency_penalty",
    "presence_penalty",
    "repetition_penalty",
    "logit_bias",
];

/// Top-level request fields that carry prompt text in non-`messages` LLM
/// request shapes. Scanned in `ScanMode::Content` in addition to
/// `messages[].content`: OpenAI legacy completions use `prompt`, the
/// Responses API and embeddings use `input`, OpenAI Responses uses
/// `instructions`, Anthropic carries a top-level `system` string, Amazon
/// Bedrock Titan text-generation carries its entire prompt in `inputText`,
/// Cohere v1 `/chat` carries the current turn in `message` and the system
/// prompt in `preamble`, and Hugging Face TGI carries its prompt in `inputs`.
/// Each may be a string, an array of strings, or an array of
/// `{type:"text", text:"..."}` parts.
///
/// Mirrors the request-side field list the sibling `ai_semantic_firewall`
/// inspects, so a provider shape one plugin reads is not silently invisible to
/// the other (issue #4792).
const CONTENT_SCAN_FIELDS: &[&str] = &[
    "prompt",
    "input",
    "instructions",
    "system",
    "inputText",
    "message",
    "preamble",
    "inputs",
];

/// Whether a [`CONTENT_SCAN_FIELDS`] entry is applied by the provider as a
/// system prompt, and is therefore suppressed when `exclude_roles` excludes
/// `system`. Anthropic/Bedrock spell it `system`; Cohere v1 spells the same
/// thing `preamble`, so the long-standing `system` carve-out has to cover both
/// or `exclude_roles: [system]` would mean different things per provider.
fn is_system_prompt_scan_field(field: &str) -> bool {
    matches!(field, "system" | "preamble")
}

/// Every accepted top-level configuration property. Configuration is parsed
/// manually from `serde_json::Value`, so this allow-list is the fail-closed
/// equivalent of `#[serde(deny_unknown_fields)]`.
const ALLOWED_CONFIG_KEYS: &[&str] = &[
    "action",
    "patterns",
    "custom_patterns",
    "scan_fields",
    "exclude_roles",
    "redaction_placeholder",
    "max_scan_bytes",
];

/// Every accepted member of one `custom_patterns` entry. Entries are parsed
/// manually from `serde_json::Value`, so this allow-list is the nested
/// equivalent of the top-level [`ALLOWED_CONFIG_KEYS`] gate: without it an
/// unsupported nested option is read as `name`/`regex`, silently ignored, and
/// never diagnosed at admission.
const ALLOWED_CUSTOM_PATTERN_KEYS: &[&str] = &["name", "regex"];

/// Upper bound on one `custom_patterns[].name`. The name is operator-supplied,
/// is substituted into `redaction_placeholder`, and is echoed in construction
/// errors, so it has to be bounded before it can be multiplied by the number of
/// matches a request produces.
///
/// Counted in CHARACTERS, not bytes, so it means exactly what the published
/// `maxLength` on that property means — a byte bound here would reject names the
/// component accepts. The byte cost of a rendered replacement is bounded
/// separately and precisely by [`MAX_REDACTION_PLACEHOLDER_BYTES`].
const MAX_CUSTOM_PATTERN_NAME_CHARS: usize = 128;

/// Hard ceiling on `custom_patterns` entries. Each entry compiles into its own
/// `Regex` and into the shared detection `RegexSet`, so the count is a
/// construction-cost bound. Same bound as `ai_response_guard`.
const MAX_CUSTOM_PATTERNS: usize = 256;

/// Hard ceiling on `max_scan_bytes`: the request body this plugin regex-scans
/// and may rewrite synchronously. Same bound as `ai_response_guard`.
const MAX_SCAN_BYTES_CEILING: usize = 64 * 1024 * 1024;

/// Upper bound on the RENDERED per-pattern redaction placeholder — the
/// configured template with `{type}` already substituted. Bounding the rendered
/// form rather than the template is what actually caps amplification: a
/// template may repeat `{type}`, so a short template plus a long pattern name
/// can still render a large replacement that every match then re-emits.
const MAX_REDACTION_PLACEHOLDER_BYTES: usize = 512;

/// How much larger than its own input one redaction pass may make a request
/// body. The input is already bounded by `max_scan_bytes`, but the OUTPUT is
/// not a function of the input alone: a short pattern with a long placeholder
/// re-emits the replacement at every match, so an admitted expanding policy
/// could otherwise turn a bounded body into an unbounded allocation and an
/// unbounded synchronous rewrite. Only net growth is charged, so a redaction
/// that shrinks or preserves the body spends nothing.
const REDACTION_OUTPUT_EXPANSION_FACTOR: usize = 4;

/// Floor for the growth allowance so a deliberately tiny `max_scan_bytes` (or a
/// very small body) still admits ordinary placeholder expansion.
const MIN_REDACTION_OUTPUT_GROWTH_BYTES: usize = 64 * 1024;

/// Absolute ceiling on the growth allowance, independent of `max_scan_bytes`.
const MAX_REDACTION_OUTPUT_GROWTH_BYTES: usize = 64 * 1024 * 1024;

/// Multiplier on a haystack's length that sets how many bytes of regex search
/// work one match walk over it may be charged (see [`BoundedMatches`]). A
/// pattern whose longest match is at most `SEARCH_WORK_FACTOR - 1` bytes can
/// never exhaust it, so only open-ended or very long custom patterns that
/// produce many matches in one string are ever refused.
const SEARCH_WORK_FACTOR: usize = 256;

/// Floor for the per-walk search-work allowance, so a short haystack never
/// refuses an ordinary number of matches.
const MIN_SEARCH_WORK_BYTES: usize = 4 * 1024 * 1024;

/// Prefix for the instance-specific marker used to defer compressed request
/// inspection until after all request-body transforms. Multiple shield
/// instances may coexist on a proxy, so each instance must own an independent
/// marker or one instance could consume another's deferred policy check.
const DEFERRED_COMPRESSED_MARKER_PREFIX: &str = "ai_prompt_shield.deferred_compressed_body.";

static DEFERRED_MARKER_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Adjacent text parts in one logical message are joined without inserting
/// model-visible content. Boundary byte offsets are retained separately, and a
/// detection is added only when a regex match actually crosses one of them.
const LOGICAL_TEXT_PART_SEPARATOR: &str = "";

/// Action to take when PII is detected.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ShieldAction {
    Reject,
    Redact,
    Warn,
}

/// How one request's declared media type is treated by this instance (see the
/// "Request scope in the ordinary modes" module note).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyScope {
    /// Never inspected: a native gRPC label (including a `grpc_web`
    /// translation), or (in `mcp_arguments`) a media type `mcp_gateway` does
    /// not admit.
    Out,
    /// A JSON media type (or, in `mcp_arguments`, no `Content-Type`). The body
    /// is inspected, and one the shield cannot read as UTF-8 JSON is
    /// uninspectable rather than silently forwarded.
    Declared,
    /// Ordinary modes only: no `Content-Type`, or a non-JSON one. The body is
    /// inspected when it parses as JSON and left alone otherwise.
    Sniffed,
}

/// How to scan the request body.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ScanMode {
    /// Only scan `content` fields within the `messages` array.
    Content,
    /// Scan the entire request body as text.
    All,
    /// Scan only `params.arguments` of MCP JSON-RPC `tools/call` requests.
    McpArguments,
}

/// Result of attempting redaction on a request body.
enum RedactionOutcome {
    /// No PII to redact, body not parseable, or over `max_scan_bytes` — the
    /// caller should forward the body unchanged without claiming redaction.
    NoChange,
    /// PII was detected and the rewritten body no longer contains any
    /// detectable PII — safe to forward and report as redacted.
    Redacted(Value),
    /// PII was detected but could not be fully removed (e.g. it was carried in
    /// an object key, or matched only a cross-token/contextual custom pattern
    /// that has no single rewritable token). The carried `Value` is the
    /// best-effort redaction (string values and numeric scalars already
    /// removed). `before_proxy` fails the request closed on this outcome rather
    /// than forwarding the residual value while falsely reporting redaction;
    /// the body-transform path, which cannot reject, still emits this
    /// best-effort body so it never forwards the *original* unredacted bytes.
    Incomplete(Value),
    /// PII was detected, but rewriting the JSON-RPC id through `serde_json`
    /// would change its wire representation. No rewritten document is safe to
    /// forward because the peer may no longer correlate its response.
    IdNotRoundTrippable,
    /// Redaction could not preserve JSON-RPC correlation metadata after
    /// parsing and serialization.
    ProgressTokenNotRoundTrippable,
    /// PII was detected in an MCP request whose shape exceeds the shared
    /// recognizer bounds, so its calls and ids cannot be preserved safely.
    UninspectableMcpRequest,
    /// Redaction could not be completed inside the per-request output/work
    /// budget (see [`REDACTION_OUTPUT_EXPANSION_FACTOR`]), or a configured
    /// pattern produced a zero-width match that would amplify at every
    /// position.
    ///
    /// Deliberately carries NO body: a partially rewritten document must never
    /// be forwarded. `before_proxy` fails the request closed, and the
    /// body-transform path leaves the wire bytes untouched so the final
    /// request-body hook — which sees the same unredacted PII — rejects before
    /// dispatch.
    BudgetExceeded,
}

/// Aggregate output/work allowance for one redaction pass over one request
/// body, shared by every string the pass rewrites.
///
/// Interior mutability because the redactors are handed to the JSON walkers as
/// `&impl Fn(&str) -> String`. The budget is created and dropped entirely
/// inside one synchronous call, so it never crosses an `.await`.
struct RedactionBudget {
    /// Remaining net growth, in bytes, that this pass may still produce.
    remaining: Cell<usize>,
    /// Set once the pass has provably failed. Every later rewrite is skipped
    /// and the caller discards the partially rewritten document.
    exhausted: Cell<bool>,
}

impl RedactionBudget {
    /// Allowance for a body of `body_len` bytes: growth is capped at a small
    /// multiple of the input, with a floor so tiny bodies still admit ordinary
    /// placeholder expansion and an absolute ceiling regardless of config.
    fn for_body(body_len: usize) -> Self {
        let limit = body_len
            .saturating_mul(REDACTION_OUTPUT_EXPANSION_FACTOR)
            .clamp(
                MIN_REDACTION_OUTPUT_GROWTH_BYTES,
                MAX_REDACTION_OUTPUT_GROWTH_BYTES,
            );
        Self {
            remaining: Cell::new(limit),
            exhausted: Cell::new(false),
        }
    }

    fn is_exhausted(&self) -> bool {
        self.exhausted.get()
    }

    fn remaining(&self) -> usize {
        self.remaining.get()
    }

    /// Mark the whole pass failed. Callers return the ORIGINAL text so no
    /// half-rewritten string is retained.
    fn fail(&self) {
        self.exhausted.set(true);
    }

    /// Charge `bytes` of net growth, failing the pass when it does not fit.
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

/// Replace every configured pattern's matches in `text` with that pattern's
/// pre-rendered placeholder, under `budget`.
///
/// Replacement is literal — the placeholder is appended verbatim, so `$0`,
/// `$1`, `${name}`, and `$$` are never expanded as capture references (the
/// same contract `regex::NoExpand` provided before this became a bounded
/// sink). Each append is checked against a per-string ceiling derived from the
/// remaining allowance, so no intermediate pass can allocate past the budget,
/// and only the pass's NET growth is charged, so a non-expanding redaction
/// spends nothing.
///
/// On refusal the ORIGINAL `text` is returned and the budget is marked failed:
/// the caller discards the document rather than forwarding a partial rewrite.
fn redact_text_bounded(text: &str, patterns: &[PiiPattern], budget: &RedactionBudget) -> String {
    if budget.is_exhausted() {
        return text.to_string();
    }
    // Live allocations (the still-resident intermediate plus the buffer being
    // written) are bounded by what the aggregate allowance can still pay for,
    // and the retained result is compacted to its length.
    let limit = text.len().saturating_add(budget.remaining());
    let Some(result) = replace_patterns_bounded(text, patterns, limit) else {
        budget.fail();
        return text.to_string();
    };
    // Charged on the JSON-escaped form: the rewritten prompt is serialized
    // back into a JSON document, where a control-character placeholder grows
    // six-fold.
    let growth = super::ai_response_guard::json_escaped_len(&result)
        .saturating_sub(super::ai_response_guard::json_escaped_len(text));
    if growth > 0 && !budget.charge_growth(growth) {
        return text.to_string();
    }
    result
}

/// Sequential literal replacement of every pattern's matches under a
/// live-capacity bound AND a per-walk search-work bound.
///
/// The allocation contract is exactly
/// `ai_response_guard`'s sequential bounded replacement: each pass
/// reads the previous pass's output while writing the next, so the new buffer
/// may use only `limit` minus the capacity of the still-resident intermediate;
/// replacement is literal; a zero-width match is refused; the result is
/// compacted. Match enumeration additionally goes through [`BoundedMatches`],
/// so an open-ended custom pattern cannot turn one pass into quadratic search
/// work. `None` is a refusal for either reason.
fn replace_patterns_bounded(text: &str, patterns: &[PiiPattern], limit: usize) -> Option<String> {
    let mut current: Option<String> = None;
    for pattern in patterns {
        let replaced = {
            let input: &str = current.as_deref().unwrap_or(text);
            let mut matches = BoundedMatches::new(pattern, input);
            let Some(first_match) = matches.next() else {
                if matches.exceeded() {
                    return None;
                }
                continue;
            };
            let room = limit.checked_sub(current.as_ref().map_or(0, String::capacity))?;
            let mut replaced = String::new();
            replaced.try_reserve_exact(input.len().min(room)).ok()?;
            let mut cursor = 0usize;
            let mut next_match = Some(first_match);
            while let Some(matched) = next_match {
                if matched.start() == matched.end() {
                    return None;
                }
                let gap = input.get(cursor..matched.start())?;
                if !super::ai_response_guard::push_within_capacity(&mut replaced, gap, room)
                    || !super::ai_response_guard::push_within_capacity(
                        &mut replaced,
                        &pattern.placeholder,
                        room,
                    )
                {
                    return None;
                }
                cursor = matched.end();
                next_match = matches.next();
            }
            if matches.exceeded() {
                return None;
            }
            let tail = input.get(cursor..)?;
            if !super::ai_response_guard::push_within_capacity(&mut replaced, tail, room) {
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

/// `Regex::find_iter` with a deterministic ceiling on the search work it may
/// spend over one haystack.
///
/// Each search the iterator runs is linear, but enumerating every match is
/// not: a search that starts at `p` may scan to the end of the haystack before
/// reporting a short match, and the next search starts again just after it. A
/// match found at `start` cannot have been decided by scanning past
/// `start + max_match_len`, so each yielded match is charged
/// `min(haystack_len, start + horizon) - previous_match_end` against an
/// allowance of `SEARCH_WORK_FACTOR` times the haystack length (floored at
/// [`MIN_SEARCH_WORK_BYTES`]). Built-in patterns carry no horizon and are never
/// charged: they are fixed expressions with no late-dying preferred
/// alternative. When the allowance runs out the iterator stops and
/// [`BoundedMatches::exceeded`] reports it, so the caller fails closed instead
/// of treating the truncated walk as complete.
struct BoundedMatches<'r, 'h> {
    matches: regex::Matches<'r, 'h>,
    haystack_len: usize,
    search_start: usize,
    horizon: Option<usize>,
    remaining: usize,
    exceeded: bool,
}

impl<'r, 'h> BoundedMatches<'r, 'h> {
    fn new(pattern: &'r PiiPattern, haystack: &'h str) -> Self {
        Self {
            matches: pattern.regex.find_iter(haystack),
            haystack_len: haystack.len(),
            search_start: 0,
            horizon: pattern.search_horizon,
            remaining: haystack
                .len()
                .saturating_mul(SEARCH_WORK_FACTOR)
                .max(MIN_SEARCH_WORK_BYTES),
            exceeded: false,
        }
    }

    /// Whether the walk stopped because the search-work allowance ran out, so
    /// the matches seen so far are NOT every match in the haystack.
    fn exceeded(&self) -> bool {
        self.exceeded
    }
}

impl<'h> Iterator for BoundedMatches<'_, 'h> {
    type Item = regex::Match<'h>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.exceeded {
            return None;
        }
        let matched = self.matches.next()?;
        if let Some(horizon) = self.horizon {
            let scanned_to = matched
                .start()
                .saturating_add(horizon)
                .min(self.haystack_len);
            let cost = scanned_to.saturating_sub(self.search_start);
            match self.remaining.checked_sub(cost) {
                Some(left) => self.remaining = left,
                None => {
                    self.exceeded = true;
                    return None;
                }
            }
        }
        self.search_start = matched.end().max(self.search_start);
        Some(matched)
    }
}

/// The search horizon charged for a custom pattern by [`BoundedMatches`]: the
/// longest match its syntax admits, in bytes, or `usize::MAX` when that length
/// is unbounded (`+`, `*`, `{n,}`) or cannot be computed. Decided once at
/// construction from the same pattern string the `Regex` compiled.
fn custom_pattern_search_horizon(regex: &str) -> usize {
    regex_syntax::parse(regex)
        .ok()
        .and_then(|hir| hir.properties().maximum_len())
        .unwrap_or(usize::MAX)
}

/// A named regex pattern for PII detection.
#[derive(Debug)]
struct PiiPattern {
    name: String,
    regex: Regex,
    /// Pre-rendered redaction placeholder for this pattern, with `{type}`
    /// already substituted with `name`. Built once at config-load time so
    /// `redact_text` does not re-render the template per pattern per call.
    placeholder: String,
    /// Search horizon charged by [`BoundedMatches`] for every match this
    /// pattern yields; `None` (built-ins) is never charged. See
    /// [`custom_pattern_search_horizon`].
    search_horizon: Option<usize>,
}

pub struct AiPromptShield {
    action: ShieldAction,
    patterns: Vec<PiiPattern>,
    /// All patterns compiled into a single DFA for O(text_len) detection
    /// regardless of pattern count. Indices align with `patterns`.
    detection_set: RegexSet,
    scan_mode: ScanMode,
    exclude_roles: HashSet<String>,
    max_scan_bytes: usize,
    /// True when action is Redact — enables transform_request_body.
    needs_body_transform: bool,
    /// Monotonic per-instance id for private request-state witness entries.
    instance_id: u64,
    /// Instance-specific metadata marker for compressed-body deferral.
    deferred_compressed_marker: String,
}

/// Built-in PII pattern definitions.
///
/// Sourced from the shared [`crate::plugins::utils::ai_pii`] table so the
/// prompt shield, response guard, and transcript audit plugins stay in lockstep.
fn builtin_pattern(name: &str) -> Option<&'static str> {
    crate::plugins::utils::ai_pii::builtin_pii_pattern(name)
}

/// True when any comma-separated content-encoding token is non-identity.
fn has_non_identity_content_encoding(headers: &HashMap<String, String>) -> bool {
    headers.get("content-encoding").is_some_and(|value| {
        value
            .split(',')
            .map(str::trim)
            .any(|token| !token.is_empty() && !token.eq_ignore_ascii_case("identity"))
    })
}

/// True when `body` consists only of JSON insignificant whitespace (or is
/// empty): there is nothing in it for any decoder to read.
fn is_json_whitespace_only(body: &[u8]) -> bool {
    body.iter()
        .all(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
}

/// Whether `body` is left alone as gRPC-Web framing under an untranslated
/// gRPC-Web label even though [`may_be_json_document`] holds for it.
///
/// That sniff deliberately reads NUL bytes ahead of a JSON-shaped character
/// as a wide-encoded document, and a genuine binary frame (flag `0x00`, then a
/// big-endian length whose bytes are often `0x00` or whitespace) can look like
/// one. Exactly one class of body is exempted: under an `application/grpc-web*`
/// label, a body that
///
/// 1. parses as a complete sequence of gRPC-Web frames under the label's
///    representation (a total structural parse, base64 or binary in text
///    mode),
/// 2. is not a plausible UTF-16 / UTF-32 document by
///    [`may_be_wide_encoded_json_document`],
/// 3. is not a JSON object or array to a UTF-8 decoder that skips NUL
///    characters between tokens, by [`may_be_nul_tolerant_json_container`],
///    and
/// 4. arrives under a label that declares no `charset` other than UTF-8 (a
///    genuine gRPC-Web client sends none; any other `charset` holds the body
///    to the declared-charset rule exactly as under `text/plain`).
///
/// Everything else under the label (a bare JSON prompt, a wide-encoded body
/// that opens a JSON object or array whatever follows, a wide-encoded JSON
/// document, with or without a byte-order mark, that also happens to frame, a
/// NUL-led UTF-8 object or array that also happens to frame) is judged exactly
/// as the same bytes would be under `text/plain`. A strict UTF-8 JSON text
/// never parses as frames: none starts with a frame flag byte (`0x00`,
/// `0x01`, `0x80`, `0x81`), and in text mode only a body starting with base64
/// `A` or `g` decodes to one.
fn is_opaque_grpc_web_framing(content_type: Option<&str>, body: &[u8]) -> bool {
    let Some(content_type) = content_type else {
        return false;
    };
    if !super::grpc_web::is_grpc_web_content_type(content_type)
        || !mcp_jsonrpc::content_type_charset_is_utf8(content_type)
    {
        return false;
    }
    let representation = if super::grpc_web::is_grpc_web_text(content_type) {
        super::grpc_web::GrpcFramingRepresentation::WebText
    } else {
        super::grpc_web::GrpcFramingRepresentation::WebBinary
    };
    super::grpc_web::bytes_are_complete_grpc_frames(body, representation)
        && !may_be_wide_encoded_json_document(body)
        && !may_be_nul_tolerant_json_container(body)
}

/// Whether `body`, read as UTF-8 by a decoder that skips NUL characters
/// wherever it skips whitespace (Newtonsoft.Json's reader does), opens a JSON
/// object or array and reads past its first entry
/// ([`reads_first_container_entry`]). Only that prefix is read: leading NUL
/// bytes, whitespace and comments, the opener, any leading `,` in an array,
/// one member name or array element (a nested array or object is followed to
/// where it closes), and the separator after it. The scan is linear, with one
/// forward pass per nesting level followed (a bounded number), no allocation
/// and no fixed byte cap, because NULs, whitespace, comments and a long first
/// member name or element are all the sender's to choose.
///
/// An empty root object or array, a root string and a root scalar are not
/// refused here: none of them carries a prompt object.
///
/// A genuine binary frame reaches the entry check only through its header:
/// flag `0x00`, then four big-endian length bytes that must read as NULs,
/// whitespace or comments up to a `{` or `[`, or all the way into the
/// message. Below 16 MiB that holds for 135,672 lengths (about 0.8%). Below
/// 64 KiB it holds for 578: 9-13, 32, 91, 123, the 256-length bands that
/// start at 0x5B00 and 0x7B00, 0x2F2A and 0x2F2F (where a comment opens), and
/// other lengths built from those bytes. Above 64 KiB, the 65,536-length
/// bands that start at 0x5B0000 and 0x7B0000 make up most of the rest. At
/// those lengths the message's first bytes must then spell a member name and
/// `:`, or an array element and `,` or `]`. The smallest length refused by
/// its header alone is 0x5B242C (5,973,036 bytes, about 5.7 MiB), whose
/// length bytes spell `[$,`. A gRPC-Web `+json` message is itself a JSON
/// object, so a frame carrying one is refused when its length bytes are all
/// NULs or whitespace (9-13, 32, 2304, ...), or end in `[` followed by
/// nothing or by NULs, whitespace, `[` or `,` (91, 0x5B00, 0x5B2C, 0x5B5B,
/// ...): its bytes are then a NUL-led JSON document, the same bytes a request
/// without that framing would carry.
fn may_be_nul_tolerant_json_container(body: &[u8]) -> bool {
    match skip_nul_tolerant_insignificant(body).split_first() {
        Some((&opener, rest)) if matches!(opener, b'{' | b'[') => {
            reads_first_container_entry(opener, rest, 0)
        }
        _ => false,
    }
}

/// Nesting depth [`reads_first_container_entry`] follows into leading nested
/// arrays and objects, and that [`nested_container_end`] skips within one
/// nested value; a body nested deeper than this is treated as JSON.
const MAX_NUL_TOLERANT_NESTING: usize = 16;

/// Whether a NUL-skipping decoder reads past the first entry of the container
/// that `opener` (`{` or `[`) opened, `bytes` being what follows the opener:
///
/// - an object: a member name (double-quoted, single-quoted, or unquoted
///   letters, digits, `_` and `$`) followed by `:`;
/// - an array, after any leading `,` (each one an undefined element to such a
///   decoder): a string or scalar token followed by `,` or `]`, a constructor
///   (`new`), a nested array or object whose own first entry is read, or any
///   other nested array or object that closes and is followed by `,`.
///
/// An empty root container is not an entry: it carries nothing. Nesting
/// deeper than [`MAX_NUL_TOLERANT_NESTING`] counts as an entry.
fn reads_first_container_entry(opener: u8, bytes: &[u8], depth: usize) -> bool {
    let entry = skip_nul_tolerant_insignificant(bytes);
    if opener == b'{' {
        let Some((&first, after_first)) = entry.split_first() else {
            return false;
        };
        let after_name = match first {
            b'"' | b'\'' => after_quoted_string(after_first, first),
            _ => after_unquoted_name(entry),
        };
        return after_name.is_some_and(|after| next_significant_is_one_of(after, b":"));
    }
    let mut element = entry;
    while let [b',', after_comma @ ..] = element {
        element = skip_nul_tolerant_insignificant(after_comma);
    }
    let Some((&first, after_first)) = element.split_first() else {
        return false;
    };
    match first {
        b'{' | b'[' => {
            depth >= MAX_NUL_TOLERANT_NESTING
                || reads_first_container_entry(first, after_first, depth + 1)
                || match nested_container_end(element) {
                    NestedContainerEnd::Closed(after) => next_significant_is_one_of(after, b","),
                    NestedContainerEnd::TooDeep => true,
                    NestedContainerEnd::Unreadable => false,
                }
        }
        b'"' | b'\'' => after_quoted_string(after_first, first)
            .is_some_and(|after| next_significant_is_one_of(after, b",]")),
        _ => after_scalar_token(element).is_some_and(|after| {
            let is_constructor = element
                .strip_prefix(b"new")
                .is_some_and(|rest| rest.len() == after.len());
            is_constructor || next_significant_is_one_of(after, b",]")
        }),
    }
}

/// Where a NUL-skipping decoder ends a nested array or object.
enum NestedContainerEnd<'a> {
    /// It closes with its own bracket; the bytes after that bracket.
    Closed(&'a [u8]),
    /// It nests more than [`MAX_NUL_TOLERANT_NESTING`] levels deep.
    TooDeep,
    /// It never closes, or a bracket closes the wrong container: the decoder
    /// fails.
    Unreadable,
}

/// Where the array or object that opens `bytes` (with `{` or `[`) ends, read
/// by a NUL-skipping decoder: strings are skipped whole, NULs, whitespace and
/// comments are passed over, and brackets must pair. One forward pass, with
/// a fixed-size stack and no allocation.
fn nested_container_end(bytes: &[u8]) -> NestedContainerEnd<'_> {
    let mut closers = [0u8; MAX_NUL_TOLERANT_NESTING];
    let mut open = 0usize;
    let mut rest = bytes;
    loop {
        let Some((&byte, after)) = skip_nul_tolerant_insignificant(rest).split_first() else {
            return NestedContainerEnd::Unreadable;
        };
        rest = after;
        match byte {
            b'{' | b'[' => {
                let Some(slot) = closers.get_mut(open) else {
                    return NestedContainerEnd::TooDeep;
                };
                *slot = if byte == b'{' { b'}' } else { b']' };
                open += 1;
            }
            b'}' | b']' => {
                let Some(innermost) = open.checked_sub(1) else {
                    return NestedContainerEnd::Unreadable;
                };
                if closers.get(innermost) != Some(&byte) {
                    return NestedContainerEnd::Unreadable;
                }
                if innermost == 0 {
                    return NestedContainerEnd::Closed(rest);
                }
                open = innermost;
            }
            b'"' | b'\'' => match after_quoted_string(rest, byte) {
                Some(after_string) => rest = after_string,
                None => return NestedContainerEnd::Unreadable,
            },
            _ => {}
        }
    }
}

/// `bytes` without leading NUL bytes and lenient whitespace
/// ([`skip_leading_lenient_whitespace`]) in any order: what a decoder that
/// skips NUL characters wherever it skips whitespace passes over.
fn skip_nul_and_lenient_whitespace(mut bytes: &[u8]) -> &[u8] {
    loop {
        match skip_leading_lenient_whitespace(bytes) {
            [0, after @ ..] => bytes = after,
            rest => return rest,
        }
    }
}

/// `bytes` without what a NUL-skipping decoder passes over between tokens:
/// NUL bytes, lenient whitespace ([`skip_nul_and_lenient_whitespace`]), and
/// complete `/* ... */` and `// ...` comments. An unterminated block comment
/// runs to the end of `bytes`.
fn skip_nul_tolerant_insignificant(mut bytes: &[u8]) -> &[u8] {
    loop {
        let rest = skip_nul_and_lenient_whitespace(bytes);
        bytes = match rest {
            [b'/', b'*', comment @ ..] => comment
                .windows(2)
                .position(|pair| pair == b"*/")
                .and_then(|end| comment.get(end + 2..))
                .unwrap_or_default(),
            [b'/', b'/', comment @ ..] => comment
                .iter()
                .position(|byte| matches!(byte, b'\n' | b'\r'))
                .and_then(|end| comment.get(end..))
                .unwrap_or_default(),
            _ => return rest,
        };
    }
}

/// Whether the first byte of `bytes` after NULs, whitespace and comments is
/// one of `expected`.
fn next_significant_is_one_of(bytes: &[u8], expected: &[u8]) -> bool {
    skip_nul_tolerant_insignificant(bytes)
        .first()
        .is_some_and(|byte| expected.contains(byte))
}

/// The bytes after the string that an unescaped `quote` closes, `bytes`
/// being what follows the opening quote; `None` when the string never closes.
fn after_quoted_string(bytes: &[u8], quote: u8) -> Option<&[u8]> {
    let mut escaped = false;
    let end = bytes.iter().position(|&byte| {
        let closes = !escaped && byte == quote;
        escaped = !escaped && byte == b'\\';
        closes
    })?;
    bytes.get(end + 1..)
}

/// The bytes after the unquoted member name (Unicode letters and digits, `_`,
/// `$`) that opens `bytes`; `None` when `bytes` does not open with one.
fn after_unquoted_name(bytes: &[u8]) -> Option<&[u8]> {
    let mut rest = bytes;
    while let Some(ch) =
        leading_char(rest).filter(|&ch| ch.is_alphanumeric() || matches!(ch, '_' | '$'))
    {
        rest = rest.get(ch.len_utf8()..).unwrap_or_default();
    }
    (rest.len() < bytes.len()).then_some(rest)
}

/// The bytes after the scalar token (a number or literal: ASCII letters,
/// digits, `+`, `-`, `.`, `_`, `$`) that opens `bytes`; `None` when `bytes`
/// does not open with one.
fn after_scalar_token(bytes: &[u8]) -> Option<&[u8]> {
    let end = bytes
        .iter()
        .position(|byte| {
            !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.' | b'_' | b'$'))
        })
        .unwrap_or(bytes.len());
    bytes.get(end..).filter(|_| end > 0)
}

/// Byte-order marks a lenient decoder honours ahead of a JSON document
/// (UTF-8, UTF-16 BE / LE, UTF-32 BE; UTF-32 LE starts with the UTF-16 LE
/// mark).
const BYTE_ORDER_MARKS: [&[u8]; 4] = [
    b"\xEF\xBB\xBF",
    b"\xFE\xFF",
    b"\xFF\xFE",
    b"\x00\x00\xFE\xFF",
];

fn starts_with_byte_order_mark(body: &[u8]) -> bool {
    BYTE_ORDER_MARKS.iter().any(|bom| body.starts_with(bom))
}

/// The characters [`may_be_json_document`] accepts as the first
/// non-whitespace character of a wide-encoded document: an object or array
/// opener, a string, or a lenient comment.
fn opens_json_document(ch: char) -> bool {
    matches!(ch, '{' | '[' | '"' | '/' | '#')
}

/// Leading whitespace a lenient decoder may skip ahead of a document: Unicode
/// whitespace (ASCII whitespace including `\v` and `\f` among it) and U+FEFF.
fn is_lenient_leading_whitespace(ch: char) -> bool {
    ch.is_whitespace() || ch == '\u{FEFF}'
}

/// The highest Unicode code point. A UTF-32 code unit above it is not text in
/// any decoder; a surrogate code unit below it may be passed through.
const MAX_UNICODE_CODE_POINT: u32 = 0x10_FFFF;

/// The BOM-less UTF-16 / UTF-32 code-unit layouts: (unit width in bytes,
/// big-endian).
const WIDE_CODE_UNIT_LAYOUTS: [(usize, bool); 4] = [(2, true), (2, false), (4, true), (4, false)];

/// `body` read as code units of `width` bytes in the given byte order. A
/// trailing partial unit is ignored.
fn wide_code_units(
    body: &[u8],
    width: usize,
    big_endian: bool,
) -> impl Iterator<Item = u32> + Clone + '_ {
    body.chunks_exact(width).map(move |unit| {
        let accumulate = |value: u32, byte: &u8| (value << 8) | u32::from(*byte);
        if big_endian {
            unit.iter().fold(0, accumulate)
        } else {
            unit.iter().rev().fold(0, accumulate)
        }
    })
}

/// Whether `units`, after leading whitespace, open a JSON object or array
/// (`{` or `[`) whose next significant code unit continues it as some decoder
/// reads it ([`continues_json_container`]). Only that prefix is read: the
/// length of the body and anything after the second significant unit do not
/// matter. A trailing partial code unit has already been dropped.
fn opens_json_container(units: impl Iterator<Item = u32>) -> bool {
    let mut significant = units
        .map(char::from_u32)
        .filter(|ch| !matches!(ch, Some(ch) if is_lenient_leading_whitespace(*ch)));
    let closer = match significant.next() {
        Some(Some('{')) => '}',
        Some(Some('[')) => ']',
        _ => return false,
    };
    significant
        .next()
        .flatten()
        .is_some_and(|next| continues_json_container(next, closer))
}

/// Whether `next`, the first character after an object or array opener and
/// any whitespace, continues a JSON document in a strict or lenient decoder:
/// the matching `closer`, a string or member name (quoted, single-quoted, or
/// unquoted), a nested container, a number, a literal, or a lenient comment.
/// Only Basic Multilingual Plane characters count; every such character is
/// one in UTF-32 whose two high bytes are `0x00`.
fn continues_json_container(next: char, closer: char) -> bool {
    u32::from(next) <= 0xFFFF
        && (next == closer
            || matches!(
                next,
                '"' | '\'' | '{' | '[' | '-' | '+' | '.' | '/' | '#' | '_' | '$'
            )
            || next.is_alphanumeric())
}

/// Whether `body` may be a UTF-16 / UTF-32 JSON document. In each wide layout
/// (UTF-16 BE / LE, UTF-32 BE / LE) it holds when either
///
/// - the leading code units open a JSON object or array and continue it
///   ([`opens_json_container`]), whatever the body's length and whatever
///   follows: a decoder that decodes lazily and stops at the end of the root
///   value never reaches a truncated or out-of-range tail, so only the prefix
///   decides; or
/// - the whole body is a whole number of the layout's code units (and, for
///   UTF-32, no unit lies above U+10FFFF), and either the first code unit
///   after leading whitespace opens a JSON document
///   ([`opens_json_document`]: a root string or a lenient comment as well as
///   an object or array), or the code units spell one root number or literal
///   surrounded only by whitespace ([`is_scalar_document`], the rule
///   [`is_wide_encoded_scalar`] applies with NUL bytes dropped).
///
/// A byte-order mark is the code unit U+FEFF, which both readings treat as
/// leading whitespace, so a document that starts with one is covered without
/// matching the mark's bytes out of alignment. A surrogate code unit
/// (U+D800..U+DFFF) never switches a reading off: some decoders pass one
/// through.
///
/// Unlike the byte-level sniff, these readings never skip or drop a U+0000
/// code unit: the decoders that read a BOM-less body as UTF-16 / UTF-32 stop
/// at one. Some UTF-8 decoders do skip NUL characters between tokens; that
/// reading is decided separately by [`may_be_nul_tolerant_json_container`].
/// (The byte-level sniff ignores NUL bytes because, unaligned, they are the
/// zero halves of ASCII code units.) That, and the rule that a container
/// opener counts only when a Basic Multilingual Plane character continues it,
/// keep a genuine gRPC frame (`0x00` flag, length bytes often `0x00` or
/// whitespace, then a protobuf tag byte, which is never `0x00`) from reading
/// as text: a single DATA frame (the shape of a gRPC-Web request) reads as
/// UTF-16BE text only when its declared length is at least 144 MiB, as
/// UTF-16LE or UTF-32LE text only when it is at least 512 MiB, and never as
/// UTF-32BE text.
///
/// So every body that a UTF-16 / UTF-32 reading, with or without a byte-order
/// mark, opens as a JSON object or array satisfies this predicate whatever
/// follows the opening, and so does every UTF-16 / UTF-32 JSON document that
/// spans the whole body.
/// Linear in the body (a bounded number of passes) and allocation-free.
fn may_be_wide_encoded_json_document(body: &[u8]) -> bool {
    WIDE_CODE_UNIT_LAYOUTS.iter().any(|&(width, big_endian)| {
        let units = wide_code_units(body, width, big_endian);
        if opens_json_container(units.clone()) {
            return true;
        }
        if !body.len().is_multiple_of(width) {
            return false;
        }
        if width == 4 && !units.clone().all(|unit| unit <= MAX_UNICODE_CODE_POINT) {
            return false;
        }
        let opens_document = units
            .clone()
            .map(char::from_u32)
            .find(|ch| !matches!(ch, Some(ch) if is_lenient_leading_whitespace(*ch)))
            .flatten()
            .is_some_and(opens_json_document);
        // A byte-order mark reads as whitespace. Any other code unit outside
        // ASCII is never part of a root scalar or its whitespace: map it to
        // NUL, which `is_scalar_document` refuses like U+0000 itself.
        opens_document
            || is_scalar_document(units.map(|unit| {
                if unit == 0xFEFF {
                    b' '
                } else {
                    u8::try_from(unit)
                        .ok()
                        .filter(u8::is_ascii)
                        .unwrap_or_default()
                }
            }))
    })
}

/// Whether `body` may be a JSON document some upstream decoder would read,
/// even when the shield's strict UTF-8 parser refuses it. A sniffed request
/// (no or a non-JSON `Content-Type`) is inspected exactly like declared JSON
/// when this holds, and left alone otherwise, so relabelling the header cannot
/// switch off a fail-closed disposition the body itself still triggers.
///
/// Every strict JSON text satisfies it. Beyond that it is deliberately
/// conservative toward what lenient decoders accept: a byte-order mark,
/// NUL bytes, mixed in any order with ASCII or Unicode whitespace, ahead of a
/// JSON-shaped first character (UTF-16 / UTF-32, or UTF-8 read by a decoder
/// that skips NULs), a leading comment (`/`, `#`), leading Unicode
/// whitespace, an object or array opener, a root string (a body that opens
/// and closes with `"`), a root number, and the `true` / `false` / `null` /
/// `NaN` / `Infinity` literals.
/// Ordinary text and binary uploads do not satisfy it. Linear in the body and
/// allocation-free.
fn may_be_json_document(body: &[u8]) -> bool {
    if starts_with_byte_order_mark(body) {
        return true;
    }
    if body.contains(&0) {
        // NUL bytes and lenient whitespace, ASCII or Unicode, in any order:
        // a UTF-8 decoder that skips NUL characters wherever it skips
        // whitespace reads the document from the first byte after them.
        let lead = skip_nul_and_lenient_whitespace(body).first().copied();
        if lead.is_some_and(|byte| opens_json_document(char::from(byte))) {
            return true;
        }
        // A BOM-less wide-encoded root number or literal (`4\0 1\0 …`).
        if is_wide_encoded_scalar(body) {
            return true;
        }
    }
    let rest = trim_trailing_lenient_whitespace(skip_leading_lenient_whitespace(body));
    match rest.first().copied() {
        None => false,
        Some(b'{' | b'[' | b'/' | b'#') => true,
        Some(b'"') => rest.len() > 1 && rest.ends_with(b"\""),
        Some(_) => is_json_like_scalar(rest),
    }
}

/// Whether `body`, read with every NUL byte dropped, is one root JSON number or
/// literal surrounded only by whitespace — the shape of a BOM-less UTF-16 /
/// UTF-32 scalar document.
fn is_wide_encoded_scalar(body: &[u8]) -> bool {
    is_scalar_document(body.iter().copied().filter(|byte| *byte != 0))
}

/// Whether `text` is one root JSON number or literal surrounded only by ASCII
/// whitespace (including `\v` and `\f`). Any other byte, NUL included, makes
/// it false. Single pass, no allocation: the token is retained in a fixed
/// buffer only as long as a literal can be.
fn is_scalar_document(text: impl Iterator<Item = u8>) -> bool {
    const LONGEST_LITERAL: usize = 9;
    let mut token = [0u8; LONGEST_LITERAL];
    let mut token_len = 0usize;
    let mut numeric = true;
    let mut has_digit = false;
    // 0: leading whitespace, 1: inside the token, 2: trailing whitespace.
    let mut state = 0u8;
    for byte in text {
        let whitespace = matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C);
        match (state, whitespace) {
            (0 | 2, true) => {}
            (0 | 1, false) => {
                state = 1;
                has_digit |= byte.is_ascii_digit();
                numeric &= matches!(byte, b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E');
                if let Some(slot) = token.get_mut(token_len) {
                    *slot = byte;
                }
                token_len = token_len.saturating_add(1);
                if !numeric && token_len > LONGEST_LITERAL {
                    return false;
                }
            }
            (1, true) => state = 2,
            _ => return false,
        }
    }
    if token_len == 0 {
        return false;
    }
    (numeric && has_digit) || token.get(..token_len).is_some_and(is_json_like_scalar)
}

/// A root JSON scalar other than a string, under strict or lenient spelling.
fn is_json_like_scalar(text: &[u8]) -> bool {
    if matches!(
        text,
        b"true" | b"false" | b"null" | b"NaN" | b"Infinity" | b"-Infinity" | b"+Infinity"
    ) {
        return true;
    }
    text.iter().any(u8::is_ascii_digit)
        && text
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E'))
}

/// `body` without its leading ASCII whitespace (including JSON5's `\v` and
/// `\f`) and leading Unicode whitespace / byte-order-mark characters, which a
/// lenient decoder may skip.
fn skip_leading_lenient_whitespace(mut body: &[u8]) -> &[u8] {
    loop {
        match body.first().copied() {
            Some(b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) => body = &body[1..],
            Some(0x80..=0xFF) => match leading_char(body) {
                Some(ch) if is_lenient_leading_whitespace(ch) => {
                    body = body.get(ch.len_utf8()..).unwrap_or_default();
                }
                _ => return body,
            },
            _ => return body,
        }
    }
}

/// `body` without its trailing ASCII whitespace.
fn trim_trailing_lenient_whitespace(mut body: &[u8]) -> &[u8] {
    while let Some((last, rest)) = body.split_last() {
        if !matches!(last, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) {
            break;
        }
        body = rest;
    }
    body
}

/// The first UTF-8 character of `bytes`, when it opens with a valid one.
fn leading_char(bytes: &[u8]) -> Option<char> {
    let prefix = bytes.get(..4).unwrap_or(bytes);
    let valid = match std::str::from_utf8(prefix) {
        Ok(text) => text,
        Err(error) => std::str::from_utf8(prefix.get(..error.valid_up_to())?).ok()?,
    };
    valid.chars().next()
}

impl AiPromptShield {
    fn reject_uninspectable_mcp_body(
        &self,
        ctx: &mut RequestContext,
        reason: &str,
    ) -> PluginResult {
        ctx.metadata
            .insert("ai_shield_rejected".to_string(), reason.to_string());
        PluginResult::Reject {
            status_code: 400,
            body: serde_json::json!({
                "error": "MCP request body could not be inspected",
                "message": reason
            })
            .to_string(),
            headers: HashMap::new(),
        }
    }

    pub fn new(config: &Value) -> Result<Self, String> {
        let Some(config_object) = config.as_object() else {
            return Err("ai_prompt_shield: config must be an object".to_string());
        };

        crate::util::unknown_keys::reject_unknown_keys(
            config_object,
            "config",
            ALLOWED_CONFIG_KEYS,
            "ai_prompt_shield: `config`: ",
        )?;

        let action = match optional_string(config, "action")?.unwrap_or("reject") {
            "reject" => ShieldAction::Reject,
            "redact" => ShieldAction::Redact,
            "warn" => ShieldAction::Warn,
            other => {
                return Err(format!(
                    "ai_prompt_shield: `action` must be one of `reject`, `redact`, or `warn`, got: {other:?}"
                ));
            }
        };

        let scan_mode = match optional_string(config, "scan_fields")?.unwrap_or("content") {
            "content" => ScanMode::Content,
            "all" => ScanMode::All,
            "mcp_arguments" => ScanMode::McpArguments,
            other => {
                return Err(format!(
                    "ai_prompt_shield: `scan_fields` must be one of `content`, `all`, or `mcp_arguments`, got: {other:?}"
                ));
            }
        };

        let exclude_roles: HashSet<String> =
            optional_string_array(config, "exclude_roles")?.unwrap_or_default();

        let redaction_template =
            optional_string(config, "redaction_placeholder")?.unwrap_or("[REDACTED:{type}]");

        let max_scan_bytes =
            optional_positive_usize(config, "max_scan_bytes")?.unwrap_or(1_048_576);
        if max_scan_bytes > MAX_SCAN_BYTES_CEILING {
            return Err(format!(
                "ai_prompt_shield: `max_scan_bytes` must be at most {MAX_SCAN_BYTES_CEILING}"
            ));
        }

        // Build pattern list from config
        let pattern_names: Vec<String> =
            optional_string_vec(config, "patterns")?.unwrap_or_else(|| {
                vec![
                    "ssn".to_string(),
                    "credit_card".to_string(),
                    "api_key".to_string(),
                    "aws_key".to_string(),
                ]
            });

        // Refuse duplicates before anything is compiled: with unknown names
        // already fatal, this bounds the list by the built-in catalog.
        super::ai_response_guard::reject_duplicate_names(
            &pattern_names,
            "ai_prompt_shield",
            "patterns",
        )?;

        let mut patterns: Vec<PiiPattern> = Vec::new();

        // Add built-in patterns. Compile failures and unknown names are
        // fatal so the operator gets a clear error instead of silently
        // losing PII coverage.
        for name in &pattern_names {
            if let Some(regex_str) = builtin_pattern(name) {
                match Regex::new(regex_str) {
                    Ok(regex) => {
                        let placeholder = render_placeholder(redaction_template, name)?;
                        patterns.push(PiiPattern {
                            name: name.clone(),
                            regex,
                            placeholder,
                            search_horizon: None,
                        });
                    }
                    Err(_) => {
                        return Err(format!(
                            "ai_prompt_shield: `patterns` built-in pattern {name:?} is invalid or too complex"
                        ));
                    }
                }
            } else {
                return Err(format!(
                    "ai_prompt_shield: `patterns` unknown built-in pattern {:?}",
                    name,
                ));
            }
        }

        // Add custom patterns
        if let Some(custom) = optional_array(config, "custom_patterns")? {
            if custom.len() > MAX_CUSTOM_PATTERNS {
                return Err(format!(
                    "ai_prompt_shield: `custom_patterns` must have at most {MAX_CUSTOM_PATTERNS} entries"
                ));
            }
            for (index, entry) in custom.iter().enumerate() {
                // Closed member set, exactly like the top-level gate: an
                // unsupported nested option must be diagnosed at admission
                // instead of being read as `name`/`regex` and dropped.
                let Some(entry_object) = entry.as_object() else {
                    return Err(format!(
                        "ai_prompt_shield: `custom_patterns[{index}]` must be an object"
                    ));
                };
                crate::util::unknown_keys::reject_unknown_keys(
                    entry_object,
                    &format!("custom_patterns[{index}]"),
                    ALLOWED_CUSTOM_PATTERN_KEYS,
                    &format!("ai_prompt_shield: `custom_patterns[{index}]`: "),
                )?;
                let name = entry_object
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or("ai_prompt_shield: `custom_patterns` entries require string `name`")?;
                if name.chars().count() > MAX_CUSTOM_PATTERN_NAME_CHARS {
                    return Err(format!(
                        "ai_prompt_shield: `custom_patterns[{index}].name` must be at most {MAX_CUSTOM_PATTERN_NAME_CHARS} characters"
                    ));
                }
                let regex_str = entry_object
                    .get("regex")
                    .and_then(Value::as_str)
                    .ok_or("ai_prompt_shield: `custom_patterns` entries require string `regex`")?;
                match Regex::new(regex_str) {
                    Ok(regex) => {
                        // A pattern that matches the empty string inserts its
                        // placeholder at every position, turning a bounded body
                        // into an unbounded rewrite. Refuse it at admission
                        // rather than discovering it per request.
                        if regex.is_match("") {
                            return Err(format!(
                                "ai_prompt_shield: `custom_patterns[{index}].regex` must not match the empty string (zero-width redaction is rejected)"
                            ));
                        }
                        let placeholder = render_placeholder(redaction_template, name)?;
                        patterns.push(PiiPattern {
                            name: name.to_string(),
                            regex,
                            placeholder,
                            search_horizon: Some(custom_pattern_search_horizon(regex_str)),
                        });
                    }
                    Err(_) => {
                        return Err(format!(
                            "ai_prompt_shield: `custom_patterns[{index}].regex` is invalid or too complex"
                        ));
                    }
                }
            }
        }

        if patterns.is_empty() {
            return Err(
                "ai_prompt_shield: no valid patterns configured — plugin will have no effect"
                    .to_string(),
            );
        }

        let needs_body_transform = action == ShieldAction::Redact;

        // Build a single combined RegexSet for O(text_len) detection.
        // Each pattern was already validated above (compiled as a Regex), so
        // RegexSet construction will not fail for pattern syntax — but we
        // propagate any error defensively.
        let detection_set =
            RegexSet::new(patterns.iter().map(|p| p.regex.as_str())).map_err(|_| {
                "ai_prompt_shield: `patterns` / `custom_patterns` detection set is invalid or too complex"
                    .to_string()
            })?;
        let marker_id = DEFERRED_MARKER_COUNTER.fetch_add(1, Ordering::Relaxed);
        let deferred_compressed_marker = format!("{DEFERRED_COMPRESSED_MARKER_PREFIX}{marker_id}");

        Ok(Self {
            action,
            patterns,
            detection_set,
            scan_mode,
            exclude_roles,
            max_scan_bytes,
            needs_body_transform,
            instance_id: marker_id,
            deferred_compressed_marker,
        })
    }

    /// Extract text segments to scan from the request body.
    fn extract_scan_text<'a>(&self, json: &'a Value) -> Vec<&'a str> {
        match self.scan_mode {
            ScanMode::All | ScanMode::McpArguments => {
                // We can't get &str from Value for the whole body easily,
                // so we'll handle this differently in the caller.
                vec![]
            }
            ScanMode::Content => {
                let mut texts = Vec::new();
                if let Some(messages) = json.get("messages").and_then(|v| v.as_array()) {
                    for msg in messages {
                        // Skip excluded roles (O(1) HashSet lookup)
                        if let Some(role) = msg.get("role").and_then(|r| r.as_str())
                            && self.exclude_roles.contains(role)
                        {
                            continue;
                        }
                        // String content
                        if let Some(content) = msg.get("content").and_then(|c| c.as_str()) {
                            texts.push(content);
                        }
                        // Array content (multimodal, and Bedrock Converse
                        // content blocks, which carry no `type` at all). A
                        // block that is not itself a text part may still carry
                        // model-visible text one level down — a Converse
                        // `toolResult`/`guardContent`, or an Anthropic
                        // `tool_result` — so it falls through to
                        // `collect_content_block_nested_text`.
                        if let Some(parts) = msg.get("content").and_then(|c| c.as_array()) {
                            for part in parts {
                                match text_content_part_text(part) {
                                    Some(text) => texts.push(text),
                                    None => collect_content_block_nested_text(part, &mut texts),
                                }
                            }
                        }
                        // OpenAI Chat Completions tool calls the client replays
                        // in its history: their arguments reach the model on
                        // the next turn exactly like content does.
                        collect_message_tool_call_arguments(msg, &mut texts);
                    }
                }
                // Many widely-used LLM request shapes do not use a `messages`
                // array: OpenAI legacy completions use `prompt`, the Responses
                // API and embeddings use `input`, and Anthropic carries a
                // top-level `system` string alongside `messages`. Without
                // scanning these, Content mode silently passes PII through on
                // those endpoints. Each field may be a string, an array of
                // strings, or an array of `{type:"text", text:"..."}` parts.
                for field in CONTENT_SCAN_FIELDS {
                    if is_system_prompt_scan_field(field) && self.exclude_roles.contains("system") {
                        continue;
                    }
                    if let Some(value) = json.get(field) {
                        collect_field_text(value, &self.exclude_roles, &mut texts);
                    }
                }
                // Google Gemini / Vertex carries no `messages` array at all:
                // turns live in `contents[].parts[].text` and the system prompt
                // in `systemInstruction.parts[].text`. Without this, Content
                // mode passed every Gemini prompt through unscanned. See
                // `collect_gemini_prompt_text`.
                collect_gemini_prompt_text(json, &self.exclude_roles, &mut texts);
                // Azure OpenAI "On Your Data" carries a per-data-source
                // instruction the backend applies as a de-facto system prompt;
                // scan it so a PII/jailbreak payload smuggled there does not slip
                // past Content mode. See `collect_azure_role_information_text`.
                collect_azure_role_information_text(json, &mut texts);
                // Cohere v1 `/chat` keeps the prior turns in
                // `chat_history[].message`, which no [`CONTENT_SCAN_FIELDS`]
                // entry reaches. See `collect_cohere_chat_history_text`.
                collect_cohere_chat_history_text(json, &self.exclude_roles, &mut texts);
                // Cohere v1 `/chat` RAG documents are arbitrary maps whose
                // eligible members all reach the model, so they are read
                // member-wise. See `collect_cohere_document_text`.
                collect_cohere_document_text(json, &mut texts);
                // Google Vertex legacy `predict` carries its prompt in
                // `instances[].prompt`. See
                // `collect_vertex_instance_prompts`.
                collect_vertex_instance_prompts(json, &self.exclude_roles, &mut texts);
                texts
            }
        }
    }

    /// Detect PII in the given text segments. Returns names of detected pattern types.
    /// Uses a single `RegexSet` DFA pass per text fragment, O(text_len)
    /// regardless of pattern count.
    ///
    /// Generic over `AsRef<str>` so callers can pass borrowed `&str` slices
    /// (`ScanMode::Content`) or owned/`Cow` text (`ScanMode::All`, which must
    /// collect stringified JSON numbers that have no backing `&str`).
    fn detect_pii<S: AsRef<str>>(&self, texts: &[S]) -> Vec<String> {
        let mut hit = vec![false; self.patterns.len()];
        for text in texts {
            for idx in self.detection_set.matches(text.as_ref()).into_iter() {
                hit[idx] = true;
            }
        }
        hit.iter()
            .enumerate()
            .filter_map(|(idx, &h)| {
                if h {
                    self.patterns.get(idx).map(|p| p.name.clone())
                } else {
                    None
                }
            })
            .collect()
    }

    /// Content-mode detection over both individual prompt fragments and a
    /// boundary-aware view of adjacent text parts in each logical message.
    ///
    /// Individual fragments preserve the established behavior. The additional
    /// pass joins only consecutive text-part objects and records their byte
    /// boundaries; a pattern is added only when one concrete regex occurrence
    /// crosses a recorded boundary. Different messages, independent embedding
    /// strings, and text runs separated by an image/non-text part are never
    /// joined.
    fn detect_pii_content_mode(&self, json: &Value) -> Vec<String> {
        let mut hit = vec![false; self.patterns.len()];
        let texts = self.extract_scan_text(json);
        for text in texts {
            for idx in self.detection_set.matches(text).into_iter() {
                hit[idx] = true;
            }
        }

        self.mark_logical_message_boundary_hits(json, &mut hit, &self.exclude_roles);

        hit.iter()
            .enumerate()
            .filter_map(|(idx, &matched)| {
                if matched {
                    self.patterns.get(idx).map(|pattern| pattern.name.clone())
                } else {
                    None
                }
            })
            .collect()
    }

    /// The shared logical-message boundary traversal, used by BOTH scan modes.
    ///
    /// Providers concatenate the adjacent text parts of one logical message
    /// into a single prompt, so a value split across two parts reaches the model
    /// intact while every per-fragment scan sees only halves. This pass joins
    /// each run of consecutive text parts, records the byte offsets of the
    /// joins, and adds a detection only when a concrete regex occurrence
    /// actually crosses one — independent messages and runs separated by a
    /// non-text part are never joined.
    ///
    /// `exclude_roles` is a parameter rather than `self.exclude_roles` because
    /// the two modes scope role exclusions differently: Content mode honours
    /// them, while `ScanMode::All` deliberately scans every value in the body
    /// regardless of role and therefore passes an empty set, so this pass can
    /// never be narrower than the token pass it supplements.
    fn mark_logical_message_boundary_hits(
        &self,
        json: &Value,
        hit: &mut [bool],
        exclude_roles: &HashSet<String>,
    ) {
        if let Some(messages) = json.get("messages").and_then(Value::as_array) {
            for message in messages {
                if message
                    .get("role")
                    .and_then(Value::as_str)
                    .is_some_and(|role| exclude_roles.contains(role))
                {
                    continue;
                }
                if let Some(content) = message.get("content") {
                    self.mark_cross_part_hits_in_value(content, hit, exclude_roles);
                }
            }
        }

        for field in CONTENT_SCAN_FIELDS {
            if is_system_prompt_scan_field(field) && exclude_roles.contains("system") {
                continue;
            }
            if let Some(value) = json.get(field) {
                self.mark_cross_part_hits_in_value(value, hit, exclude_roles);
            }
        }

        // Gemini concatenates the `parts[]` of one turn into a single prompt
        // exactly as OpenAI concatenates adjacent text content parts, so give
        // them the same boundary-crossing pass — otherwise a value split across
        // two adjacent `parts` entries would evade the scan.
        for_each_gemini_parts(json, exclude_roles, &mut |parts| {
            self.mark_adjacent_text_part_hits(parts, hit);
        });
    }

    /// Find adjacent content-part runs recursively within one prompt field.
    fn mark_cross_part_hits_in_value(
        &self,
        value: &Value,
        hit: &mut [bool],
        exclude_roles: &HashSet<String>,
    ) {
        match value {
            Value::Array(items) => {
                self.mark_adjacent_text_part_hits(items, hit);
                for item in items {
                    let Value::Object(object) = item else {
                        continue;
                    };
                    if object
                        .get("role")
                        .and_then(Value::as_str)
                        .is_some_and(|role| exclude_roles.contains(role))
                    {
                        continue;
                    }
                    // An OpenAI Responses function-result item carries its
                    // model-visible text under `output`, not `content`, and that
                    // payload can be an array of adjacent text parts too.
                    if let Some(output) = function_call_output_payload(object) {
                        self.mark_cross_part_hits_in_value(output, hit, exclude_roles);
                        continue;
                    }
                    if let Some(content) = object.get("content") {
                        self.mark_cross_part_hits_in_value(content, hit, exclude_roles);
                    }
                }
            }
            Value::Object(object) => {
                if object
                    .get("role")
                    .and_then(Value::as_str)
                    .is_some_and(|role| exclude_roles.contains(role))
                {
                    return;
                }
                if let Some(output) = function_call_output_payload(object) {
                    self.mark_cross_part_hits_in_value(output, hit, exclude_roles);
                    return;
                }
                if let Some(content) = object.get("content") {
                    self.mark_cross_part_hits_in_value(content, hit, exclude_roles);
                }
            }
            _ => {}
        }
    }

    /// Scan each run of consecutive text content parts as one logical string,
    /// retaining byte offsets for every part boundary. Matches wholly contained
    /// in one part are already handled by the ordinary fragment scan; only
    /// boundary-crossing occurrences are added here.
    fn mark_adjacent_text_part_hits(&self, items: &[Value], hit: &mut [bool]) {
        let mut joined = String::new();
        let mut boundaries = Vec::new();
        let mut part_count = 0usize;

        for item in items {
            let Some(text) = text_content_part_text(item) else {
                if part_count > 1 {
                    self.mark_joined_boundary_hits(&joined, &boundaries, hit);
                }
                joined.clear();
                boundaries.clear();
                part_count = 0;
                continue;
            };

            if part_count > 0 {
                boundaries.push(joined.len());
                joined.push_str(LOGICAL_TEXT_PART_SEPARATOR);
            }
            joined.push_str(text);
            part_count += 1;
        }

        if part_count > 1 {
            self.mark_joined_boundary_hits(&joined, &boundaries, hit);
        }
    }

    /// Mark patterns with at least one occurrence crossing a retained part
    /// boundary. Regex matches and boundary offsets are both ordered, so the
    /// inner walk is monotonic rather than restarting for each match.
    ///
    /// A pattern a fragment scan already matched needs no walk at all. A walk
    /// that exhausts its search-work allowance ([`BoundedMatches`]) marks the
    /// pattern as matched: the joined text does match it, and an unproven
    /// boundary verdict must fail closed rather than open.
    fn mark_joined_boundary_hits(&self, joined: &str, boundaries: &[usize], hit: &mut [bool]) {
        for pattern_index in self.detection_set.matches(joined).into_iter() {
            if hit.get(pattern_index).copied().unwrap_or(true) {
                continue;
            }
            let Some(pattern) = self.patterns.get(pattern_index) else {
                continue;
            };
            let mut boundary_index = 0usize;
            let mut crossed = false;
            let mut matches = BoundedMatches::new(pattern, joined);
            for matched in matches.by_ref() {
                while boundaries
                    .get(boundary_index)
                    .is_some_and(|boundary| *boundary <= matched.start())
                {
                    boundary_index += 1;
                }
                if boundaries
                    .get(boundary_index)
                    .is_some_and(|boundary| *boundary < matched.end())
                {
                    crossed = true;
                    break;
                }
            }
            if (crossed || matches.exceeded())
                && let Some(slot) = hit.get_mut(pattern_index)
            {
                *slot = true;
            }
        }
    }

    /// Fallback PII scan for a declared-JSON `ScanMode::All` body that failed
    /// to parse. The decoded walker (`collect_json_strings`) needs a parsed
    /// `Value`; a malformed JSON body has none.
    ///
    /// For `Reject`/`Warn` the documented all-mode contract is "scans the
    /// entire body", so the raw text is scanned first and a hit is reported by
    /// pattern name, exactly like a parsed body's. It returns nothing for
    /// Content mode (there are no prompt fields to locate) and for `Redact` (an
    /// unparseable body cannot be rewritten). Callers treat an empty result on
    /// such a body as uninspectable ([`Self::handle_uninspectable_body`]), never
    /// as clean: a lenient upstream decoder may still read it.
    fn detect_pii_raw_fallback(&self, body: &str) -> Vec<String> {
        if self.scan_mode != ScanMode::All || self.action == ShieldAction::Redact {
            return Vec::new();
        }
        self.detect_pii(std::slice::from_ref(&body))
    }

    /// `ScanMode::All` detection: the union of two passes over the parsed JSON.
    ///
    /// 1. Decoded walker (`collect_json_strings`): scans each JSON token after
    ///    serde has resolved `\uXXXX` and other escapes, so escaped PII in
    ///    string values, object keys, and numeric scalars is caught exactly as
    ///    the backend LLM will see it. This is the coverage issue #1714 added.
    /// 2. Raw-body pass: runs the `RegexSet` over `raw` (the serialized request
    ///    body). The original all-mode scan was raw-only, and some patterns —
    ///    notably operator-supplied `custom_patterns` — depend on JSON context
    ///    that spans tokens (e.g. `"password"\s*:`) or match scalar shapes the
    ///    decoded walker drops (booleans/null, e.g. `"allow_pii"\s*:\s*true`).
    ///    Testing the key and value as separate tokens never reconstructs that
    ///    context, so without this pass those patterns regress to no-match.
    ///
    /// 3. Logical-message boundary pass
    ///    (`mark_logical_message_boundary_hits`): the same traversal Content
    ///    mode uses, so a value split across two adjacent text parts of one
    ///    message is caught here too. Neither of the first two passes can see
    ///    it — the decoded walker visits each part as a separate token, and the
    ///    raw serialization carries JSON punctuation between them — yet the
    ///    provider concatenates the parts into one prompt. All-mode scans every
    ///    value regardless of role, so this pass runs with NO role exclusions;
    ///    it can only ever be broader than the token pass it supplements.
    ///
    /// Unioning the passes only ever *adds* detections, so this strictly hardens
    /// all-mode coverage: escaped-value PII (pass 1), cross-token/contextual
    /// patterns plus dropped scalars (pass 2), and cross-part values (pass 3)
    /// are all caught. Every pass feeds the reject/warn decision; the redact
    /// path additionally re-scans the rewritten body so any detection a token
    /// rewrite cannot remove fails closed rather than forwarding PII while
    /// claiming redaction succeeded.
    fn detect_pii_all_mode(&self, json: &Value, raw: &str) -> Vec<String> {
        let mut hit = vec![false; self.patterns.len()];
        // Pass 1: decoded tokens.
        let mut texts: Vec<Cow<'_, str>> = Vec::new();
        collect_json_strings(json, &mut texts, true);
        for text in &texts {
            for idx in self.detection_set.matches(text.as_ref()).into_iter() {
                hit[idx] = true;
            }
        }
        // Pass 2: raw serialized body (cross-token / contextual patterns).
        // Matches wholly contained in an exempt top-level structural scalar are
        // ignored here too; otherwise the raw pass would re-introduce the exact
        // false positive the decoded walker excludes. Contextual matches that
        // span a key/colon remain enforceable because they are not contained by
        // the scalar's byte range.
        let preserved_spans = collect_preserved_top_level_scalar_spans(raw, json);
        for idx in self.detection_set.matches(raw).into_iter() {
            if hit[idx] {
                continue;
            }
            if preserved_spans.is_empty() {
                hit[idx] = true;
                continue;
            }
            let Some(pattern) = self.patterns.get(idx) else {
                continue;
            };
            let mut span_index = 0usize;
            let mut matches = BoundedMatches::new(pattern, raw);
            let outside_preserved = matches.by_ref().any(|matched| {
                !match_is_inside_ordered_span(
                    matched.start()..matched.end(),
                    &preserved_spans,
                    &mut span_index,
                )
            });
            // An exhausted walk proved nothing about the remaining matches, so
            // it counts as a hit (fail closed).
            if outside_preserved || matches.exceeded() {
                hit[idx] = true;
            }
        }
        // Pass 3: logical-message boundaries. All-mode applies no role
        // exclusions, so an empty set is passed rather than `self.exclude_roles`
        // (`HashSet::new()` does not allocate).
        let no_role_exclusions: HashSet<String> = HashSet::new();
        self.mark_logical_message_boundary_hits(json, &mut hit, &no_role_exclusions);
        hit.iter()
            .enumerate()
            .filter_map(|(idx, &h)| {
                if h {
                    self.patterns.get(idx).map(|p| p.name.clone())
                } else {
                    None
                }
            })
            .collect()
    }

    /// `ScanMode::McpArguments` detection: only the `params.arguments` of each
    /// MCP `tools/call` in a singleton or batch.
    ///
    /// Two passes per call, unioned: the decoded walk (string values, object
    /// keys, and numeric scalars after serde resolved every escape — the text
    /// the tool receives) and a pass over the arguments' compact serialization,
    /// so a contextual `custom_pattern` spanning a key and its value (such as
    /// `"password"\s*:`) still matches. No structural exemption applies:
    /// every argument is caller-supplied tool input. Other members, other
    /// methods, and the rest of the envelope are not scanned.
    fn detect_pii_mcp_arguments(&self, json: &Value) -> Vec<String> {
        let mut hit = vec![false; self.patterns.len()];
        for call in mcp_jsonrpc::tool_calls_in_value(json) {
            let Some(arguments) = call.arguments else {
                continue;
            };
            let mut texts: Vec<Cow<'_, str>> = Vec::new();
            collect_json_strings(arguments, &mut texts, false);
            for text in &texts {
                for idx in self.detection_set.matches(text.as_ref()).into_iter() {
                    hit[idx] = true;
                }
            }
            let serialized = arguments.to_string();
            for idx in self.detection_set.matches(&serialized).into_iter() {
                hit[idx] = true;
            }
        }
        hit.iter()
            .enumerate()
            .filter_map(|(idx, &h)| {
                if h {
                    self.patterns.get(idx).map(|p| p.name.clone())
                } else {
                    None
                }
            })
            .collect()
    }

    /// How this instance treats a request with this `Content-Type`.
    ///
    /// `mcp_arguments` accepts exactly what `mcp_gateway` accepts — the MCP
    /// JSON media types (`application/json`, `application/json-rpc`, `+json`)
    /// or no `Content-Type` at all — so omitting the header cannot carry a
    /// tool call past the shield; anything else is out of scope.
    ///
    /// The ordinary modes never let the header remove a body from inspection:
    /// a native gRPC label (by the proxy's own delimiter-aware classifier, so
    /// `application/grpc-webhook+json` is NOT gRPC) is out of scope, a JSON
    /// media type is declared JSON, and everything else — including no
    /// `Content-Type` and an untranslated gRPC-Web label — is sniffed. (A
    /// `grpc_web` translation rewrites the gRPC-Web label to native gRPC
    /// before this runs.) Under a gRPC-Web label the bytes decide: genuine
    /// frames are left alone (see `is_opaque_grpc_web_framing`), and a bare
    /// JSON prompt is inspected.
    fn body_scope(&self, content_type: Option<&str>) -> BodyScope {
        if self.scan_mode == ScanMode::McpArguments {
            return match content_type {
                None => BodyScope::Declared,
                Some(value) if mcp_jsonrpc::content_type_is_json(value) => BodyScope::Declared,
                Some(_) => BodyScope::Out,
            };
        }
        match content_type {
            Some(value) if is_native_grpc_content_type(value.as_bytes()) => BodyScope::Out,
            Some(value) if is_framed_grpc_content_type(value) => BodyScope::Sniffed,
            Some(value) if is_json_content_type(value) => BodyScope::Declared,
            _ => BodyScope::Sniffed,
        }
    }

    /// Whether a request method carries a body this instance inspects. The
    /// ordinary modes cover every body-carrying write method an inference or
    /// prompt endpoint uses (`POST`, `PUT`, `PATCH`); `mcp_arguments` keeps the
    /// MCP transport's `POST`. One predicate for buffering, both inspection
    /// hooks, the representation claim, and both transform variants, so another
    /// body plugin forcing a buffer can never widen the shield's rewrites.
    fn method_in_scope(&self, method: &str) -> bool {
        method.eq_ignore_ascii_case("POST")
            || (self.scan_mode != ScanMode::McpArguments
                && (method.eq_ignore_ascii_case("PUT") || method.eq_ignore_ascii_case("PATCH")))
    }

    /// Refuse an in-scope body this instance cannot read for inspection, with
    /// a fixed low-cardinality reason that never echoes a body byte.
    fn reject_uninspectable_body(&self, ctx: &mut RequestContext, reason: &str) -> PluginResult {
        ctx.metadata
            .insert("ai_shield_rejected".to_string(), reason.to_string());
        PluginResult::Reject {
            status_code: 400,
            body: serde_json::json!({
                "error": "Request body could not be inspected",
                "message": reason
            })
            .to_string(),
            headers: HashMap::new(),
        }
    }

    /// Refuse (or, in warn mode, record) a declared-JSON body in an ordinary
    /// scan mode that cannot be read as UTF-8 JSON (`non_utf8_body`,
    /// `malformed_json`). Forwarding it would hand a lenient upstream decoder
    /// (BOM / UTF-16 / UTF-32 auto-detection, `NaN`, comments, trailing commas)
    /// content this shield never inspected.
    fn handle_uninspectable_body(
        &self,
        ctx: &mut RequestContext,
        reason: &'static str,
    ) -> PluginResult {
        if self.action == ShieldAction::Warn {
            warn_sampled!(
                reason,
                "ai_prompt_shield: request body could not be inspected (warn mode)"
            );
            ctx.metadata
                .insert("ai_shield_warnings".to_string(), reason.to_string());
            return PluginResult::Continue;
        }
        warn_sampled!(
            reason,
            "ai_prompt_shield: rejecting request body that could not be inspected"
        );
        self.reject_uninspectable_body(ctx, reason)
    }

    /// Refuse (or, in warn mode, record) a body whose member names are
    /// duplicated, in every scan mode. `serde_json` keeps the LAST duplicate
    /// while many upstream parsers keep the FIRST, so the shield would scan one
    /// document and forward another: `{"content":"<PII>","content":"hi"}` is
    /// scanned as `hi` and delivered as the PII (GHSA-c78j-5w9p-cpq6,
    /// GHSA-49cr-v28q-9hgp). In `mcp_arguments` mode it decides which
    /// `params.arguments` a server executes. Reject and redact refuse rather
    /// than canonicalize: reject forwards the original bytes, and a redact
    /// rewrite that collapsed the duplicates would silently change the
    /// request.
    fn handle_ambiguous_body(&self, ctx: &mut RequestContext) -> PluginResult {
        if self.action == ShieldAction::Warn {
            ctx.metadata.insert(
                "ai_shield_warnings".to_string(),
                "ambiguous_json".to_string(),
            );
            return PluginResult::Continue;
        }
        ctx.metadata.insert(
            "ai_shield_rejected".to_string(),
            "ambiguous_json".to_string(),
        );
        PluginResult::Reject {
            status_code: 400,
            body: serde_json::json!({
                "error": "Request body could not be inspected",
                "message": if self.scan_mode == ScanMode::McpArguments {
                    "Request blocked because the MCP request body has duplicate member names."
                } else {
                    "Request blocked because the JSON request body has duplicate member names."
                }
            })
            .to_string(),
            headers: HashMap::new(),
        }
    }

    /// Whether a declared-JSON request (every in-scope `mcp_arguments`
    /// request, or a JSON media type in the ordinary modes) declares a
    /// `charset` other than UTF-8 (see
    /// [`mcp_jsonrpc::content_type_charset_is_utf8`]). A sniffed request is
    /// never refused on its `charset`: its label is not a JSON claim.
    fn has_unsupported_charset(&self, scope: BodyScope, headers: &HashMap<String, String>) -> bool {
        scope == BodyScope::Declared
            && headers
                .get("content-type")
                .is_some_and(|value| !mcp_jsonrpc::content_type_charset_is_utf8(value))
    }

    /// Refuse (or, in warn mode, record) a declared-JSON request whose
    /// `Content-Type` declares a non-UTF-8 `charset`. The shield reads the body
    /// as UTF-8; an upstream that decodes by the declared charset (UTF-7 is
    /// plain ASCII JSON) would read content this shield never saw
    /// (GHSA-4f9m-cfqg-fhx9). Decided from headers alone, before any parse.
    fn handle_unsupported_charset(&self, ctx: &mut RequestContext) -> PluginResult {
        const REASON: &str = "unsupported_charset";
        if self.action == ShieldAction::Warn {
            warn_sampled!(
                reason = REASON,
                "ai_prompt_shield: request declares a non-UTF-8 charset (warn mode)"
            );
            ctx.metadata
                .insert("ai_shield_warnings".to_string(), REASON.to_string());
            return PluginResult::Continue;
        }
        warn_sampled!(
            reason = REASON,
            "ai_prompt_shield: rejecting request that declares a non-UTF-8 charset"
        );
        if self.scan_mode == ScanMode::McpArguments {
            return self.reject_uninspectable_mcp_body(ctx, REASON);
        }
        self.reject_uninspectable_body(ctx, REASON)
    }

    /// Refuse (or, in warn mode, record) an `mcp_arguments` body whose
    /// whole-document parse failed but which may still carry a `tools/call`
    /// (see [`mcp_body_may_carry_tool_call`]). Its arguments were never
    /// inspected, so enforcing actions fail closed rather than forward a call
    /// the gateway may admit member by member (GHSA-f2jp-59r9-fp64) or a
    /// lenient upstream parser may accept.
    fn handle_unparseable_mcp_body(&self, ctx: &mut RequestContext) -> PluginResult {
        const REASON: &str = "jsonrpc_request_unparseable";
        if self.action == ShieldAction::Warn {
            warn_sampled!(
                reason = REASON,
                "ai_prompt_shield: MCP request body could not be parsed for inspection (warn mode)"
            );
            ctx.metadata
                .insert("ai_shield_warnings".to_string(), REASON.to_string());
            return PluginResult::Continue;
        }
        warn_sampled!(
            reason = REASON,
            "ai_prompt_shield: rejecting MCP request body that could not be parsed for inspection"
        );
        self.reject_uninspectable_mcp_body(ctx, REASON)
    }

    /// Whether the ORIGINAL request contains a raw-body match that token
    /// rewriting cannot remove — i.e. an individual match in the serialized body
    /// whose matched byte span is not fully contained inside the serialized span
    /// of a single rewritable value (a string VALUE or numeric scalar). Such a
    /// match (e.g. a contextual `custom_pattern` like `"password"\s*:`, which
    /// spans a key name, the surrounding quotes, and the colon) covers structural
    /// bytes that lie outside any value, so `redact_json_strings` — which only
    /// rewrites string values and numbers — can never remove it. The request is
    /// therefore unredactable and must fail closed.
    ///
    /// Matching is done per individual occurrence (`Regex::find_iter`), NOT per
    /// pattern index. A single custom regex can alternate a removable value
    /// alternative with an unremovable structural-context alternative (for
    /// example `(?:"password"\s+:)|(?:\w+@\w+\.\w+)`); if the value alternative
    /// hits a token, an index-level "this pattern matched a token" flag would
    /// wrongly mark the structural-context occurrence removable too. Testing
    /// each matched occurrence by byte span avoids that suppression so the
    /// contextual occurrence is still caught.
    ///
    /// Removability is decided by BYTE-SPAN containment in the raw body, not by
    /// substring containment in decoded tokens. The substring test was unsound:
    /// a structural match (key + colon) could be wrongly judged removable merely
    /// because an unrelated string VALUE happened to contain the same decoded
    /// text — e.g. with pattern `"password"\s+:` and body
    /// `{"password" : "hunter2", "note": "\"password\" :"}`, the real
    /// `"password" :` field match would be "absorbed" by the `note` value while
    /// the key/colon it actually spans can never be rewritten. Tying each match
    /// to a concrete value span fixes that: a match overlapping any structural
    /// byte (a key, a `:`/`,`, container brackets, or inter-token whitespace)
    /// falls outside every value span and is correctly treated as unredactable.
    ///
    /// This is computed from the ORIGINAL body, independent of the rewritten
    /// body's serialization, precisely so a whitespace-sensitive contextual
    /// match cannot be "cleared" by the minification that `serde_json::to_string`
    /// applies to the rewritten body. Using minified output as proof of removal
    /// is unsound: minification can erase the formatting a raw regex depended on
    /// even though nothing was redacted.
    ///
    /// Object KEY spans are intentionally excluded from the rewritable-value set
    /// (`redact_json_strings` cannot rename keys), so a raw match that overlaps
    /// only a key is treated as non-removable here. PII carried purely in a key
    /// name is still caught — by `redacted_body_has_residual_pii`, whose key text
    /// survives minification unchanged — so it does not need to drive this
    /// contextual verdict as well.
    fn original_has_unredactable_contextual_match(&self, raw: &str) -> bool {
        // Cheap DFA pre-check: nothing fired on the raw body at all.
        if !self.detection_set.is_match(raw) {
            return false;
        }
        // Byte spans of the rewritable values (string VALUES + numeric scalars;
        // NOT keys, NOT structural punctuation). Computed once over the raw body.
        let value_spans = collect_json_value_spans(raw);
        // A raw match is removable iff its byte span lies entirely within one
        // value span AND the same pattern can actually match the decoded value
        // representation that `redact_json_strings` rewrites. Span containment
        // keeps structural matches from being absorbed by unrelated values, but
        // it is not sufficient by itself: a raw-body regex can match JSON escape
        // syntax such as `\u0061` inside a string value, while the redactor only
        // sees serde's decoded `a`.
        for pattern in &self.patterns {
            let mut removable_by_value_span = vec![None; value_spans.len()];
            let mut span_index = 0usize;
            let mut matches = BoundedMatches::new(pattern, raw);
            for m in matches.by_ref() {
                while value_spans
                    .get(span_index)
                    .is_some_and(|span| span.end < m.start())
                {
                    span_index += 1;
                }
                let Some(span) = value_spans.get(span_index) else {
                    return true;
                };
                if span.start > m.start() || m.end() > span.end {
                    return true;
                }

                let removable = match removable_by_value_span.get(span_index).copied().flatten() {
                    Some(removable) => removable,
                    None => {
                        let removable =
                            raw_value_is_removable_by_value_redactor(raw, pattern, span);
                        let Some(slot) = removable_by_value_span.get_mut(span_index) else {
                            return true;
                        };
                        *slot = Some(removable);
                        removable
                    }
                };

                if !removable {
                    return true;
                }
            }
            // A walk that ran out of search work never saw the remaining
            // matches, so their removability is unproven: fail closed.
            if matches.exceeded() {
                return true;
            }
        }
        false
    }

    /// Parse the body as JSON, apply mode-appropriate redaction, and return a
    /// [`RedactionOutcome`]. Returns `NoChange` when the body isn't valid JSON,
    /// is over `max_scan_bytes`, or contains no PII to redact (so callers don't
    /// waste serialization on a no-op); `Redacted` when PII was detected and
    /// fully removed; `Incomplete` when PII was detected but some could not be
    /// rewritten in place; `BudgetExceeded` when rewriting could not complete
    /// inside this request's aggregate output/work allowance, in which case NO
    /// document is returned at all.
    ///
    /// Shared between `before_proxy` (which uses this to update
    /// `ctx.metadata["request_body"]` so downstream `before_proxy` plugins
    /// see redacted text) and `transform_request_body` (which uses the
    /// returned `Value` to rewrite the wire body on the backend dispatch
    /// path). Keeping the two paths in lockstep guarantees both see the
    /// same redacted bytes regardless of which path actually runs.
    fn apply_redaction_in_place(&self, body: &str) -> RedactionOutcome {
        if body.len() > self.max_scan_bytes {
            return RedactionOutcome::NoChange;
        }
        let Ok(json) = serde_json::from_str::<Value>(body) else {
            return RedactionOutcome::NoChange;
        };
        self.redact_parsed_document(body, json)
    }

    /// [`Self::apply_redaction_in_place`] for a caller that already parsed
    /// `body` into `json` (and checked it against `max_scan_bytes`), so the
    /// request path does not parse the same bytes twice.
    fn redact_parsed_document(&self, body: &str, mut json: Value) -> RedactionOutcome {
        // One aggregate output/work allowance for this whole pass. Every
        // rewritten string is charged against it, so an expanding policy cannot
        // turn a bounded body into an unbounded rewrite (see
        // [`RedactionBudget::for_body`]).
        let budget = RedactionBudget::for_body(body.len());

        if self.scan_mode == ScanMode::All {
            // Gate on the same union detection used for reject/warn so the
            // redact path can't silently miss cross-token/contextual matches.
            let detected = self.detect_pii_all_mode(&json, body);
            if detected.is_empty() {
                return RedactionOutcome::NoChange;
            }
            // Decide UP FRONT, against the unmodified original, whether any hit
            // is a raw-only contextual match that token rewriting cannot remove.
            // Captured before mutation so the verdict can't depend on the
            // minified serialization of the rewritten body (see
            // `original_has_unredactable_contextual_match`).
            let unredactable_contextual = self.original_has_unredactable_contextual_match(body);
            // Run structured redaction first on known prompt-content
            // fields (messages[].content) so recognized chat-completion
            // shapes are handled with the correct template. Then run the
            // recursive walker to cover any PII in sibling fields
            // (metadata, tool arguments, custom top-level strings) that
            // the structured redactor doesn't touch. The recursive walker
            // preserves only TOP-LEVEL structural scalar values (model
            // names, IDs, request parameters) so they remain untouched
            // while PII hidden under nested structural keys is still
            // redacted. Running structured first is safe because its
            // [REDACTED:...] placeholders do not match any PII regex on the
            // subsequent recursive pass.
            let has_known_messages = json
                .get("messages")
                .and_then(|m| m.as_array())
                .is_some_and(|arr| !arr.is_empty());
            if has_known_messages {
                self.redact_body(&mut json, &budget);
            }
            redact_json_strings(&mut json, &self.patterns, true, &budget);

            // Redaction ran out of its output/work allowance (or hit a
            // zero-width match). The document in hand is partially rewritten,
            // so it is discarded rather than forwarded.
            if budget.is_exhausted() {
                return RedactionOutcome::BudgetExceeded;
            }

            // Fail closed when redaction provably could not remove the PII:
            //   1. A raw-only contextual match in the original (no rewritable
            //      token) — decided above against the unmodified body so
            //      minification can't erase the signal.
            //   2. The rewritten body still has residual PII in a decoded token
            //      (e.g. PII carried in an object key, which is never rewritten).
            // Either case means forwarding would leak the value while reporting
            // it redacted. `[REDACTED:...]` placeholders match no PII pattern, so
            // a fully-redacted token re-scans clean.
            if unredactable_contextual || self.redacted_body_has_residual_pii(&json) {
                return RedactionOutcome::Incomplete(json);
            }
            return RedactionOutcome::Redacted(json);
        }

        if self.scan_mode == ScanMode::McpArguments {
            if self.detect_pii_mcp_arguments(&json).is_empty() {
                return RedactionOutcome::NoChange;
            }
            if matches!(
                mcp_jsonrpc::scan_request_bytes(body.as_bytes()),
                mcp_jsonrpc::RequestScan::Uninspectable(_)
            ) {
                return RedactionOutcome::UninspectableMcpRequest;
            }
            if !mcp_ids_round_trip(body) {
                return RedactionOutcome::IdNotRoundTrippable;
            }
            if !mcp_progress_tokens_round_trip(body) {
                return RedactionOutcome::ProgressTokenNotRoundTrippable;
            }
            mcp_jsonrpc::for_each_tool_call_arguments_mut(&mut json, |arguments| {
                redact_json_strings(arguments, &self.patterns, false, &budget);
            });
            if budget.is_exhausted() {
                return RedactionOutcome::BudgetExceeded;
            }
            // Object keys are never rewritten and a contextual pattern can span
            // tokens, so re-detect over the rewritten arguments and fail closed
            // on anything left.
            return if self.detect_pii_mcp_arguments(&json).is_empty() {
                RedactionOutcome::Redacted(json)
            } else {
                RedactionOutcome::Incomplete(json)
            };
        }

        // Content mode: only redact within messages
        if self.detect_pii_content_mode(&json).is_empty() {
            return RedactionOutcome::NoChange;
        }
        self.redact_body(&mut json, &budget);
        if budget.is_exhausted() {
            return RedactionOutcome::BudgetExceeded;
        }
        // Adjacent text-part matches can span two independently rewritable JSON
        // strings. Redacting either fragment in isolation may be ambiguous or a
        // no-op, so re-run the boundary-aware detector and fail closed if any
        // configured pattern remains.
        if self.detect_pii_content_mode(&json).is_empty() {
            RedactionOutcome::Redacted(json)
        } else {
            RedactionOutcome::Incomplete(json)
        }
    }

    /// After `ScanMode::All` redaction, decide whether any *unredactable* PII
    /// still remains, so the caller can fail closed instead of forwarding it
    /// while reporting the body as redacted.
    ///
    /// This must mirror `redact_json_strings`' structural carve-out: top-level
    /// structural scalar values (`model`, `id`, request parameters, …) are
    /// deliberately preserved even when they incidentally match a PII regex, so
    /// they are NOT residual leaks and must not trigger a fail-closed. To run
    /// the same union detection (decoded tokens + a raw-body pass for
    /// cross-token/contextual custom patterns) without those preserved scalars
    /// re-triggering, we scan a copy of the body whose top-level structural
    /// scalars have been blanked to an empty string. Blanking only the scalar
    /// values keeps the surrounding JSON structure intact, so a contextual
    /// pattern such as `"password"\s*:` still matches while a preserved
    /// `"max_tokens": 123456789` no longer does.
    ///
    /// What this still catches: PII in an object key (`{"a@b.com": …}`), a
    /// string/number the walker failed to rewrite, and contextual custom
    /// patterns that have no single rewritable token — all genuine
    /// "detected but not removed" cases.
    fn redacted_body_has_residual_pii(&self, json: &Value) -> bool {
        let mut check = json.clone();
        if let Value::Object(map) = &mut check {
            for (key, value) in map.iter_mut() {
                if should_preserve_top_level_scalar(key, value) {
                    *value = Value::String(String::new());
                }
            }
        }
        let serialized = check.to_string();
        !self.detect_pii_all_mode(&check, &serialized).is_empty()
    }

    /// Apply redaction to message content fields in the JSON body, charging
    /// every rewrite against the caller's aggregate output allowance.
    fn redact_body(&self, json: &mut Value, budget: &RedactionBudget) {
        if let Some(messages) = json.get_mut("messages").and_then(|v| v.as_array_mut()) {
            for msg in messages.iter_mut() {
                // Skip excluded roles (O(1) HashSet lookup)
                if let Some(role) = msg.get("role").and_then(|r| r.as_str())
                    && self.exclude_roles.contains(role)
                {
                    continue;
                }

                // String content
                if let Some(content) = msg.get("content").and_then(|c| c.as_str()) {
                    let redacted = self.redact_text(content, budget);
                    if redacted != content {
                        msg["content"] = Value::String(redacted);
                    }
                }

                // Array content (multimodal, and Bedrock Converse content
                // blocks). Mirrors the `extract_scan_text` walk exactly, via
                // the shared `text_content_part_text` gate, then the same
                // fall-through to the nested tool-result / guarded text a
                // non-text block can still carry.
                if let Some(parts) = msg.get_mut("content").and_then(|c| c.as_array_mut()) {
                    let redact = |text: &str| self.redact_text(text, budget);
                    for part in parts.iter_mut() {
                        if !redact_content_part_text(part, &redact) {
                            redact_content_block_nested_text(part, &redact);
                        }
                    }
                }

                // Mirrors `collect_message_tool_call_arguments`.
                redact_message_tool_call_arguments(msg, &|text| self.redact_text(text, budget));
            }
        }

        // Redact the same non-`messages` prompt fields scanned by
        // `extract_scan_text` so Content-mode detection and redaction stay
        // symmetric — otherwise PII in `prompt`/`input`/`system` would be
        // reported as redacted but forwarded unredacted (a fail-open bypass).
        for field in CONTENT_SCAN_FIELDS {
            if is_system_prompt_scan_field(field) && self.exclude_roles.contains("system") {
                continue;
            }
            if let Some(value) = json.get_mut(field) {
                redact_field_text(value, &self.exclude_roles, &|text| {
                    self.redact_text(text, budget)
                });
            }
        }
        // Same symmetry contract for the Gemini turns and system instruction
        // scanned by `collect_gemini_prompt_text`.
        redact_gemini_prompt_text(json, &self.exclude_roles, &|text| {
            self.redact_text(text, budget)
        });
        // Keep redaction symmetric with detection: `extract_scan_text` scans
        // Azure "On Your Data" `role_information`, so redact it here too —
        // otherwise Redact mode would report the PII removed while forwarding it
        // unredacted (a fail-open bypass).
        redact_azure_role_information(json, &|text| self.redact_text(text, budget));
        // Same symmetry contract for the Cohere history and Vertex legacy
        // `predict` instances scanned above.
        redact_cohere_chat_history_text(json, &self.exclude_roles, &|text| {
            self.redact_text(text, budget)
        });
        redact_cohere_document_text(json, &|text| self.redact_text(text, budget));
        redact_vertex_instance_prompts(json, &self.exclude_roles, &|text| {
            self.redact_text(text, budget)
        });
    }

    /// Replace all PII pattern matches in the text with the redaction
    /// placeholder, charged against `budget`.
    ///
    /// Placeholders are pre-rendered at construction time so each call does no
    /// template formatting on the hot path, and a pattern with no match in this
    /// string allocates nothing at all. See [`redact_text_bounded`] for the
    /// literal-replacement and budget contracts.
    fn redact_text(&self, text: &str, budget: &RedactionBudget) -> String {
        redact_text_bounded(text, &self.patterns, budget)
    }

    /// Enforce the configured scan ceiling without silently bypassing reject or
    /// redact policy. Warn mode remains observational but records a bounded
    /// metadata event instead of silently skipping the request.
    fn handle_oversize_body(&self, ctx: &mut RequestContext, body_size: usize) -> PluginResult {
        match self.action {
            ShieldAction::Warn => {
                warn_sampled!(
                    body_size,
                    max_scan_bytes = self.max_scan_bytes,
                    "ai_prompt_shield: request body exceeds scan ceiling (warn mode)"
                );
                ctx.metadata.insert(
                    "ai_shield_warnings".to_string(),
                    "body_too_large".to_string(),
                );
                PluginResult::Continue
            }
            ShieldAction::Reject | ShieldAction::Redact => {
                warn_sampled!(
                    body_size,
                    max_scan_bytes = self.max_scan_bytes,
                    "ai_prompt_shield: rejecting request body above scan ceiling"
                );
                ctx.metadata.insert(
                    "ai_shield_rejected".to_string(),
                    "body_too_large".to_string(),
                );
                PluginResult::Reject {
                    status_code: 413,
                    body: serde_json::json!({
                        "error": "Request body exceeds AI prompt shield scan limit",
                        "message": "Request blocked because the prompt body is too large to inspect safely."
                    })
                    .to_string(),
                    headers: HashMap::new(),
                }
            }
        }
    }

    /// Apply the configured action to detections taken over the FINAL
    /// backend-visible body.
    ///
    /// `redact` cannot rewrite wire bytes from the final hook, so PII that is
    /// still present at dispatch time is an unfulfilled redaction obligation and
    /// fails the request closed — whether it survived a compressed deferral or
    /// was reintroduced by a later body transform.
    fn decide_final_request_body(
        &self,
        ctx: &mut RequestContext,
        detected: Vec<String>,
    ) -> PluginResult {
        if detected.is_empty() {
            return PluginResult::Continue;
        }
        match self.action {
            ShieldAction::Reject => {
                debug!(
                    "ai_prompt_shield: PII detected in the final request body (types: {:?}), rejecting request",
                    detected
                );
                ctx.metadata
                    .insert("ai_shield_rejected".to_string(), detected.join(","));
                PluginResult::Reject {
                    status_code: 400,
                    body: serde_json::json!({
                        "error": "PII detected in request",
                        "detected_types": detected,
                        "message": "Request blocked: potential PII detected. Remove sensitive data before sending to AI provider."
                    })
                    .to_string(),
                    headers: HashMap::new(),
                }
            }
            ShieldAction::Warn => {
                warn_sampled!(
                    "ai_prompt_shield: PII detected in the final request body (types: {:?}), passing through (warn mode)",
                    detected
                );
                ctx.metadata
                    .insert("ai_shield_warnings".to_string(), detected.join(","));
                PluginResult::Continue
            }
            ShieldAction::Redact => {
                // This hook can reject but cannot replace the final wire bytes.
                // Forwarding would leak the plaintext body, so redaction policy
                // fails closed on any PII still present in the dispatched
                // representation.
                warn_sampled!(
                    "ai_prompt_shield: PII detected in the final request body (types: {:?}) but that body cannot be rewritten, rejecting request",
                    detected
                );
                ctx.metadata
                    .insert("ai_shield_rejected".to_string(), detected.join(","));
                PluginResult::Reject {
                    status_code: 400,
                    body: serde_json::json!({
                        "error": "PII detected in request",
                        "detected_types": detected,
                        "message": "Request blocked: sensitive data reached the backend-visible body and could not be redacted safely."
                    })
                    .to_string(),
                    headers: HashMap::new(),
                }
            }
        }
    }

    /// Handle a compressed body that remained encoded, or a deferred body that
    /// could not be decoded as UTF-8 JSON. Enforcing actions fail closed; warn
    /// mode records the uninspectable condition and continues by design.
    fn handle_uninspectable_deferred_body(
        &self,
        ctx: &mut RequestContext,
        reason: &'static str,
    ) -> PluginResult {
        match self.action {
            ShieldAction::Warn => {
                warn_sampled!(
                    reason,
                    "ai_prompt_shield: deferred request body could not be inspected (warn mode)"
                );
                ctx.metadata
                    .insert("ai_shield_warnings".to_string(), reason.to_string());
                PluginResult::Continue
            }
            ShieldAction::Reject | ShieldAction::Redact => {
                warn_sampled!(
                    reason,
                    "ai_prompt_shield: rejecting uninspectable deferred request body"
                );
                ctx.metadata
                    .insert("ai_shield_rejected".to_string(), reason.to_string());
                PluginResult::Reject {
                    status_code: 400,
                    body: serde_json::json!({
                        "error": "Request body could not be inspected",
                        "message": "Request blocked because the encoded prompt body could not be inspected safely."
                    })
                    .to_string(),
                    headers: HashMap::new(),
                }
            }
        }
    }
}

/// Whether an `mcp_arguments` body that the whole-document `Value` parse
/// refused may still carry a `tools/call`.
///
/// Two readers can execute a call this shield never inspected. `mcp_gateway`
/// admits a batch member by member, each with its own serde recursion budget,
/// so a batch can exceed the whole-document limit while every member is
/// admitted (GHSA-f2jp-59r9-fp64). And a lenient upstream (Python's `json`,
/// JSON5) accepts `NaN`, `Infinity`, comments, or trailing commas that serde
/// refuses. Neither can be ruled out from strict parsing, so any object- or
/// array-shaped body that names `tools/call` or contains a JSON escape counts
/// ([`mcp_jsonrpc::may_carry_tool_call`]), as does UTF-16 / UTF-32 JSON (NUL
/// bytes ahead of a JSON-shaped first character), a byte-order mark, or a first
/// byte after ASCII whitespace that is `/`, `#` (a comment), or non-ASCII.
/// Bodies not recognizable as such a document — an empty bridged body, a REST
/// body, base64 gRPC-Web text, malformed JSON naming no call — pass as before.
/// The cost is a BOM prefix check, a leading-whitespace scan, and `memchr` /
/// `memmem` passes, all bounded by `max_scan_bytes`, which every caller checks
/// first; nothing is parsed.
fn mcp_body_may_carry_tool_call(body: &[u8]) -> bool {
    mcp_jsonrpc::may_carry_tool_call(body)
}

/// JSON-RPC numeric ids are wire tokens. Refuse redaction if serde's Value
/// representation would rewrite an exponent, fraction, or integer outside its
/// exact signed/unsigned range.
fn mcp_ids_round_trip(body: &str) -> bool {
    match mcp_jsonrpc::scan_request_bytes(body.as_bytes()) {
        mcp_jsonrpc::RequestScan::ToolCalls { members, .. } => {
            members.iter().filter_map(|member| member.id).all(|id| {
                let token = id.get();
                if !token
                    .as_bytes()
                    .first()
                    .is_some_and(|byte| *byte == b'-' || byte.is_ascii_digit())
                {
                    return true;
                }
                token
                    .parse::<i64>()
                    .map(|value| value.to_string() == token)
                    .or_else(|_| token.parse::<u64>().map(|value| value.to_string() == token))
                    .unwrap_or(false)
            })
        }
        mcp_jsonrpc::RequestScan::NoToolCall => true,
        mcp_jsonrpc::RequestScan::Uninspectable(_) => false,
    }
}

/// Redaction serializes the full JSON value, so a progress token must also
/// retain its original JSON token or the peer may lose progress correlation.
fn mcp_progress_tokens_round_trip(body: &str) -> bool {
    #[derive(serde::Deserialize)]
    struct Request<'a> {
        #[serde(borrow)]
        params: Option<&'a serde_json::value::RawValue>,
    }

    #[derive(serde::Deserialize)]
    struct Params<'a> {
        #[serde(borrow, rename = "_meta")]
        meta: Option<&'a serde_json::value::RawValue>,
    }

    #[derive(serde::Deserialize)]
    struct Meta<'a> {
        #[serde(borrow, rename = "progressToken")]
        progress_token: Option<&'a serde_json::value::RawValue>,
    }

    fn member_round_trips(raw: &serde_json::value::RawValue) -> bool {
        let Ok(request) = serde_json::from_str::<Request>(raw.get()) else {
            return false;
        };
        let Some(params) = request.params else {
            return true;
        };
        let Ok(params) = serde_json::from_str::<Params>(params.get()) else {
            return false;
        };
        let Some(meta) = params.meta else {
            return true;
        };
        let Ok(meta) = serde_json::from_str::<Meta>(meta.get()) else {
            return false;
        };
        let Some(token) = meta.progress_token else {
            return true;
        };
        match serde_json::from_str::<Value>(token.get()) {
            // Strings and null stay JSON-equal after re-serialization.
            Ok(Value::String(_) | Value::Null) => true,
            Ok(value) => serde_json::to_string(&value).is_ok_and(|text| text == token.get()),
            Err(_) => false,
        }
    }

    let first = body
        .as_bytes()
        .iter()
        .copied()
        .find(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'));
    if first == Some(b'[') {
        serde_json::from_str::<Vec<&serde_json::value::RawValue>>(body)
            .ok()
            .is_some_and(|members| members.iter().all(|member| member_round_trips(member)))
    } else {
        serde_json::from_str::<&serde_json::value::RawValue>(body)
            .ok()
            .is_some_and(member_round_trips)
    }
}

#[async_trait]
impl Plugin for AiPromptShield {
    fn name(&self) -> &str {
        "ai_prompt_shield"
    }

    fn is_authorize_plugin(&self) -> bool {
        false
    }

    fn priority(&self) -> u16 {
        super::priority::AI_PROMPT_SHIELD
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        crate::plugins::PluginHooks::BEFORE_PROXY
    }

    fn supported_protocols(&self) -> &'static [super::ProxyProtocol] {
        // Native gRPC protobuf/framed messages have no supported prompt-schema
        // contract here. Advertise HTTP only so operators cannot attach this
        // shield as an inert fail-closed control on ProxyProtocol::Grpc.
        // gRPC-Web continues through the HTTP/gRPC-Web composed view. Genuine
        // frames are left alone by the ordinary JSON modes; `mcp_arguments`
        // accepts +json media types only when their bodies are bare JSON.
        super::HTTP_ONLY_PROTOCOLS
    }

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
        // The constructor refuses an instance without patterns, so every
        // instance may need to inspect bodies.
        true
    }

    fn should_buffer_request_body(&self, ctx: &RequestContext) -> bool {
        // Every request this instance may inspect is buffered — in the
        // ordinary modes that is every `POST` / `PUT` / `PATCH` without a
        // native gRPC label, whatever its `Content-Type` says (an untranslated
        // gRPC-Web label included), so omitting or relabelling the header
        // cannot keep a JSON body away from the shield.
        self.method_in_scope(&ctx.method)
            && self.body_scope(ctx.headers.get("content-type").map(String::as_str))
                != BodyScope::Out
    }

    async fn before_proxy(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        // Only process body-carrying methods in scope (see `method_in_scope`).
        if !self.method_in_scope(&ctx.method) {
            return PluginResult::Continue;
        }

        // Check content-type. In `mcp_arguments` mode, `+json` media types
        // (including `application/grpc-web+json`) are explicitly in scope.
        // Other modes skip a native gRPC label (a `grpc_web` translation, or a
        // native request, which HTTP_ONLY_PROTOCOLS already excludes) and sniff
        // every other body, an untranslated gRPC-Web label included (see
        // `body_scope`).
        let scope = self.body_scope(headers.get("content-type").map(String::as_str));
        if scope == BodyScope::Out {
            return PluginResult::Continue;
        }

        if self.scan_mode == ScanMode::McpArguments && has_non_identity_content_encoding(headers) {
            return self.reject_uninspectable_mcp_body(ctx, "unsupported_content_encoding");
        }

        // A non-UTF-8 `charset` is decided from headers, before any parse. Warn
        // mode records it and scans nothing: the body is not read as the text
        // an upstream will decode.
        if self.has_unsupported_charset(scope, headers) {
            return self.handle_unsupported_charset(ctx);
        }

        // Decompression may occur later in request-body transforms. Mark a
        // declared-JSON request for deferred inspection instead of parsing
        // compressed bytes and silently allowing it. A sniffed body that is
        // still encoded here is decided by the final hook, over the plaintext
        // the representation gate stages for an enforcing instance (see
        // `enforces_final_request_body_policy`).
        if has_non_identity_content_encoding(headers) {
            if scope == BodyScope::Declared {
                ctx.metadata
                    .insert(self.deferred_compressed_marker.clone(), "true".to_string());
            }
            return PluginResult::Continue;
        }

        // Get request body. The proxy publishes no UTF-8 view of a buffered
        // body that is not valid UTF-8, but always records its size, so a
        // missing view beside a recorded size is a non-UTF-8 body, not an
        // absent one. A declared-JSON body in an ordinary mode is then
        // uninspectable; `mcp_arguments` leaves that verdict to the final hook
        // (see the "MCP tool arguments" module note), and so does a sniffed
        // body, whose bytes only the final hook sees.
        let body = match ctx.metadata.get("request_body") {
            Some(b) if !b.is_empty() => b.as_str(),
            Some(_) => return PluginResult::Continue,
            None => {
                if scope == BodyScope::Declared
                    && self.scan_mode != ScanMode::McpArguments
                    && ctx.metadata.contains_key("request_body_size_bytes")
                {
                    return self.handle_uninspectable_body(ctx, "non_utf8_body");
                }
                return PluginResult::Continue;
            }
        };

        // A sniffed body is held to exactly the declared-JSON rules once it may
        // be a JSON document at all — including its `charset`, its size, and
        // a strict-parse failure — and left alone otherwise (a text or binary
        // upload), so relabelling the header changes nothing about a JSON
        // prompt (see `may_be_json_document`).
        if scope == BodyScope::Sniffed {
            if !may_be_json_document(body.as_bytes())
                || is_opaque_grpc_web_framing(
                    headers.get("content-type").map(String::as_str),
                    body.as_bytes(),
                )
            {
                return PluginResult::Continue;
            }
            if self.has_unsupported_charset(BodyScope::Declared, headers) {
                return self.handle_unsupported_charset(ctx);
            }
        }

        // Size limit check.
        if body.len() > self.max_scan_bytes {
            let body_size = body.len();
            return self.handle_oversize_body(ctx, body_size);
        }

        // A body whose member names are duplicated is read one way here and
        // possibly another way by the upstream that consumes it, in every scan
        // mode (see `handle_ambiguous_body`). Screen the exact bytes before any
        // parse; ordinary malformed JSON keeps its own disposition below.
        if ctx.json_scan_memo.ambiguity_str(body).is_some() {
            return self.handle_ambiguous_body(ctx);
        }

        // Detect PII and capture streaming intent from the same parsed JSON.
        // Scan-all mode walks decoded JSON string values instead of raw bytes
        // so JSON escapes cannot hide PII or prompt-injection payloads from the
        // detector while the backend sees the decoded text. The parsed document
        // is kept so redaction does not parse the same bytes again.
        //
        // The streaming flag is captured before mutating `ctx.metadata`
        // because `body` borrows from `ctx.metadata.get("request_body")`.
        let (detected, is_streaming_request, parsed) = match self.scan_mode {
            ScanMode::All | ScanMode::Content => match serde_json::from_str::<Value>(body) {
                Ok(json) => {
                    let is_streaming = json.get("stream").and_then(|s| s.as_bool()) == Some(true);
                    let detected = if self.scan_mode == ScanMode::All {
                        self.detect_pii_all_mode(&json, body)
                    } else {
                        self.detect_pii_content_mode(&json)
                    };
                    (detected, is_streaming, Some(json))
                }
                Err(_) => {
                    // A body consisting only of whitespace carries nothing for
                    // any decoder to read.
                    if is_json_whitespace_only(body.as_bytes()) {
                        return PluginResult::Continue;
                    }
                    // Declared JSON the strict parser refuses: all-mode
                    // reject/warn still report raw PII by name, and anything
                    // else is uninspectable rather than silently forwarded.
                    let raw = self.detect_pii_raw_fallback(body);
                    if raw.is_empty() {
                        return self.handle_uninspectable_body(ctx, "malformed_json");
                    }
                    (raw, false, None)
                }
            },
            // A JSON-RPC envelope carries no `stream` flag. A body the
            // whole-document parse refuses passes only when it is not
            // recognizable as a JSON document that could carry a call:
            // `mcp_gateway` admits each batch member with its own recursion
            // budget (GHSA-f2jp-59r9-fp64), and a lenient upstream parser
            // accepts what serde refuses.
            ScanMode::McpArguments => match serde_json::from_str::<Value>(body) {
                Ok(json) => {
                    let is_streaming = json.get("stream").and_then(|s| s.as_bool()) == Some(true);
                    (
                        self.detect_pii_mcp_arguments(&json),
                        is_streaming,
                        Some(json),
                    )
                }
                Err(_) => {
                    if mcp_body_may_carry_tool_call(body.as_bytes()) {
                        return self.handle_unparseable_mcp_body(ctx);
                    }
                    return PluginResult::Continue;
                }
            },
        };

        let clean_body_digest = if detected.is_empty() {
            Some(crate::fips::approved::Sha256::digest(body.as_bytes()))
        } else {
            None
        };

        // `body` borrow released — safe to mutate ctx.metadata now.
        // In `mcp_arguments` mode, defer publishing `ai_request_streaming` to
        // `on_final_request_body_with_context` (via the private witness or the
        // re-parsed final body) so a later body transform changing `stream`
        // from `true` to `false` cannot leave a stale streaming marker behind.
        if is_streaming_request && self.scan_mode != ScanMode::McpArguments {
            ctx.metadata
                .insert("ai_request_streaming".to_string(), "true".to_string());
        }

        if let Some(digest) = clean_body_digest {
            ctx.plugin_state_mut()
                .ai_prompt_shield_clean_hashes
                .insert(self.instance_id, (digest, is_streaming_request));
            return PluginResult::Continue;
        }

        match self.action {
            ShieldAction::Reject => {
                debug!(
                    "ai_prompt_shield: PII detected (types: {:?}), rejecting request",
                    detected
                );
                ctx.metadata
                    .insert("ai_shield_rejected".to_string(), detected.join(","));
                PluginResult::Reject {
                    status_code: 400,
                    body: serde_json::json!({
                        "error": "PII detected in request",
                        "detected_types": detected,
                        "message": "Request blocked: potential PII detected. Remove sensitive data before sending to AI provider."
                    })
                    .to_string(),
                    headers: HashMap::new(),
                }
            }
            ShieldAction::Warn => {
                warn_sampled!(
                    "ai_prompt_shield: PII detected (types: {:?}), passing through (warn mode)",
                    detected
                );
                ctx.metadata
                    .insert("ai_shield_warnings".to_string(), detected.join(","));
                PluginResult::Continue
            }
            ShieldAction::Redact => {
                // Materialize the redacted body NOW (not just in
                // `transform_request_body`) so we can overwrite
                // `ctx.metadata["request_body"]`. Downstream `before_proxy`
                // plugins read the buffered body from that metadata key
                // and act on its contents — most importantly,
                // `ai_federation` (priority 4060) consumes the body as-is
                // to dispatch a direct provider request and then returns
                // `RejectBinary`. `RejectBinary` short-circuits the
                // backend dispatch path entirely, so
                // `transform_request_body` never runs and the un-redacted
                // bytes would otherwise be forwarded to the AI provider.
                // Updating the metadata here ensures every downstream
                // consumer — whether they reach the backend dispatch path
                // or terminate the request from another `before_proxy`
                // plugin — sees the redacted form.
                //
                // Re-fetch the body as an owned `String` rather than
                // reusing the earlier `&str` borrow on `ctx.metadata`:
                // the borrow checker can't see that the existing borrow
                // ends before the upcoming mutations, and cloning the
                // body once on this path is cheap relative to the regex
                // walk we're about to do. The document parsed above is
                // reused rather than parsed a second time.
                //
                // `transform_request_body` still runs on the normal
                // backend dispatch path and re-applies the same redaction
                // to the wire body. The double walk is cheap because
                // `[REDACTED:...]` placeholders don't match any PII
                // pattern, so the second pass is a no-op on already
                // redacted strings.
                let original_body = ctx
                    .metadata
                    .get("request_body")
                    .cloned()
                    .unwrap_or_default();
                let outcome = match parsed {
                    Some(json) => self.redact_parsed_document(&original_body, json),
                    None => self.apply_redaction_in_place(&original_body),
                };
                match outcome {
                    RedactionOutcome::Redacted(json) => {
                        // Only claim redaction once the rewritten body is
                        // verified free of detectable PII (see
                        // `apply_redaction_in_place`).
                        ctx.metadata
                            .insert("ai_shield_redacted".to_string(), detected.join(","));
                        if let Ok(serialized) = serde_json::to_string(&json) {
                            ctx.metadata
                                .insert("request_body".to_string(), serialized.clone());
                            ctx.request_body_bytes = Some(bytes::Bytes::from(serialized));
                        }
                        PluginResult::Continue
                    }
                    RedactionOutcome::Incomplete(_) => {
                        // PII was detected but could not be fully removed from
                        // the body (e.g. carried in an object key, or matching
                        // only a cross-token custom pattern). Fail closed
                        // rather than forward the value while reporting it
                        // redacted.
                        warn_sampled!(
                            "ai_prompt_shield: PII detected (types: {:?}) could not be fully redacted, rejecting request",
                            detected
                        );
                        ctx.metadata
                            .insert("ai_shield_rejected".to_string(), detected.join(","));
                        PluginResult::Reject {
                            status_code: 400,
                            body: serde_json::json!({
                                "error": "PII detected in request",
                                "detected_types": detected,
                                "message": "Request blocked: sensitive data could not be redacted. Remove sensitive data before sending to AI provider."
                            })
                            .to_string(),
                            headers: HashMap::new(),
                        }
                    }
                    RedactionOutcome::IdNotRoundTrippable => {
                        warn_sampled!(
                            "ai_prompt_shield: MCP id does not round-trip; refusing redaction"
                        );
                        ctx.metadata.insert(
                            "ai_shield_rejected".to_string(),
                            "jsonrpc_id_not_round_trippable".to_string(),
                        );
                        PluginResult::Reject {
                            status_code: 400,
                            body: serde_json::json!({
                                "error": "MCP JSON-RPC id cannot be preserved during redaction",
                                "detected_types": detected,
                                "message": "Request blocked because redacting the tool arguments would change the JSON-RPC id representation."
                            })
                            .to_string(),
                            headers: HashMap::new(),
                        }
                    }
                    RedactionOutcome::ProgressTokenNotRoundTrippable => {
                        ctx.metadata.insert(
                            "ai_shield_rejected".to_string(),
                            "jsonrpc_progress_token_not_round_trippable".to_string(),
                        );
                        PluginResult::Reject {
                            status_code: 400,
                            body: serde_json::json!({
                                "error": "MCP progress token cannot be preserved during redaction",
                                "detected_types": detected,
                                "message": "Request blocked because redacting tool arguments would change the JSON-RPC progress token representation."
                            })
                            .to_string(),
                            headers: HashMap::new(),
                        }
                    }
                    RedactionOutcome::UninspectableMcpRequest => {
                        ctx.metadata.insert(
                            "ai_shield_rejected".to_string(),
                            "jsonrpc_request_uninspectable".to_string(),
                        );
                        PluginResult::Reject {
                            status_code: 400,
                            body: serde_json::json!({
                                "error": "MCP JSON-RPC request exceeds inspection bounds",
                                "detected_types": detected,
                                "message": "Request blocked because the tool-call batch exceeds the fixed MCP inspection bounds (32 members, 1 MiB, 256 KiB per member)."
                            })
                            .to_string(),
                            headers: HashMap::new(),
                        }
                    }
                    RedactionOutcome::BudgetExceeded => {
                        // The configured policy would expand this body past its
                        // aggregate redaction allowance (or produced a
                        // zero-width match). Nothing partially rewritten is
                        // forwarded; the request is refused as un-redactable at
                        // this size, matching the scan-ceiling disposition.
                        warn_sampled!(
                            body_size = original_body.len(),
                            "ai_prompt_shield: redaction exceeded the request output budget, rejecting request"
                        );
                        ctx.metadata.insert(
                            "ai_shield_rejected".to_string(),
                            "redaction_budget_exceeded".to_string(),
                        );
                        PluginResult::Reject {
                            status_code: 413,
                            body: serde_json::json!({
                                "error": "Request body exceeds AI prompt shield redaction limit",
                                "message": "Request blocked because redacting the prompt body would exceed the safe rewrite budget."
                            })
                            .to_string(),
                            headers: HashMap::new(),
                        }
                    }
                    RedactionOutcome::NoChange => {
                        // `detected` is non-empty (checked above) yet redaction
                        // found nothing to change. This should not happen for a
                        // parseable in-range body, but if it does, do not claim
                        // redaction and do not forward unredacted PII.
                        warn_sampled!(
                            "ai_prompt_shield: PII detected (types: {:?}) but redaction produced no change, rejecting request",
                            detected
                        );
                        ctx.metadata
                            .insert("ai_shield_rejected".to_string(), detected.join(","));
                        PluginResult::Reject {
                            status_code: 400,
                            body: serde_json::json!({
                                "error": "PII detected in request",
                                "detected_types": detected,
                                "message": "Request blocked: sensitive data could not be redacted. Remove sensitive data before sending to AI provider."
                            })
                            .to_string(),
                            headers: HashMap::new(),
                        }
                    }
                }
            }
        }
    }

    fn needs_final_request_body_context(&self) -> bool {
        true
    }

    /// Claim the finalized backend-visible representation for an enforcing
    /// instance, so the shared request representation gate reduces a content
    /// coding to plaintext before the hook below reads it — or fails the request
    /// closed when it cannot (`GHSA-3973-47g5-4mcx`).
    ///
    /// The claim is decided from configuration and request state only, never by
    /// decoding `body`. `warn` never claims: it cannot refuse anything, so a
    /// body it merely fails to observe must not become a `400`. Every in-scope
    /// request is claimed, sniffed ones included: whether an encoded sniffed
    /// body is a JSON prompt can only be decided over its plaintext, so the
    /// `Content-Type` must not decide whether a decoder runs. An enforcing
    /// shield therefore refuses a compressed upload on its route that the gate
    /// cannot decode, whatever its media type.
    fn enforces_final_request_body_policy(
        &self,
        ctx: &RequestContext,
        headers: &HashMap<String, String>,
        _body: &[u8],
    ) -> bool {
        if self.action == ShieldAction::Warn {
            return false;
        }
        if !self.method_in_scope(&ctx.method) {
            return false;
        }
        self.body_scope(headers.get("content-type").map(String::as_str)) != BodyScope::Out
    }

    /// The authoritative policy decision over the exact backend-visible request
    /// body, after every `transform_request_body` hook has run.
    ///
    /// Scope is decided again from the FINAL headers rather than inherited from
    /// `before_proxy`: a later header rewrite (`text/plain` relabelled to
    /// `application/json`, say) can bring a request into scope that the early
    /// hook skipped, and the core buffers it for exactly that reason. Every
    /// in-scope request therefore gets substantive inspection here:
    ///
    /// * **Revalidation.** Later body transforms can put policy-relevant
    ///   content back into a body `before_proxy` decided. Re-running detection
    ///   over the dispatched bytes is what keeps the shield's verdict a
    ///   statement about what the backend receives rather than about a
    ///   pre-transform approximation. `redact` fails closed here: this hook can
    ///   refuse a request but cannot rewrite wire bytes, so PII surviving to
    ///   this point is an unfulfilled redaction obligation.
    /// * **Deferred compressed bodies.** The body was still encoded during
    ///   `before_proxy` and was never inspected, so an unreadable representation
    ///   is itself a fail-closed condition for enforcing actions.
    ///
    /// A declared-JSON body that is not readable UTF-8 JSON is uninspectable in
    /// both classes and fails closed for enforcing actions, exactly as it does
    /// in `before_proxy`. A sniffed body gets exactly the same treatment when
    /// it may be a JSON document ([`may_be_json_document`]) and is left alone
    /// otherwise.
    async fn on_final_request_body_with_context(
        &self,
        ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        // The deferral marker is instance-private and CONSUMED here, so
        // co-located shield instances never consume each other's deferred
        // check.
        let deferred = ctx
            .metadata
            .remove(&self.deferred_compressed_marker)
            .is_some();

        if !self.method_in_scope(&ctx.method) {
            return PluginResult::Continue;
        }

        let scope = self.body_scope(headers.get("content-type").map(String::as_str));
        if scope == BodyScope::Out {
            return PluginResult::Continue;
        }

        // The same `Content-Type` gets the same charset decision as in
        // `before_proxy`: a request that hook passed still passes, one it
        // refused never reaches here, and only a header a later transform
        // rewrote to a non-UTF-8 charset is refused at this point.
        if self.has_unsupported_charset(scope, headers) {
            return self.handle_unsupported_charset(ctx);
        }

        // Read through the shared gate: when a content coding is present on a
        // claimed request the gate has already staged the decoded plaintext, and
        // scanning the encoded octets instead would find nothing.
        let decoded_view = ctx.inspectable_final_request_body_owned();
        let body: &[u8] = match decoded_view.as_deref() {
            Some(plaintext) => plaintext,
            None => {
                if has_non_identity_content_encoding(headers) {
                    // `warn` never claims, so an encoded sniffed body has no
                    // plaintext view and nothing says it is JSON at all; it is
                    // left alone rather than recorded on every compressed
                    // upload. Enforcing actions claimed it and fail closed.
                    if scope == BodyScope::Sniffed && !deferred && self.action == ShieldAction::Warn
                    {
                        return PluginResult::Continue;
                    }
                    // Nothing reduced this body to plaintext — no `compression`
                    // instance decoded it and (for `warn`, which never claims)
                    // the gate did not either.
                    return self.handle_uninspectable_deferred_body(ctx, "compressed_body");
                }
                body
            }
        };

        // A sniffed body is held to exactly the declared-JSON rules below once
        // it may be a JSON document at all — its `charset`, its size, UTF-8,
        // and a strict-parse failure — and left alone otherwise (a text or
        // binary upload), mirroring `before_proxy`.
        // A request already selected by the compressed-body deferral is a JSON
        // candidate by that selection, so it skips the sniff — but never the
        // charset rule its final headers now impose.
        if scope == BodyScope::Sniffed {
            if !deferred
                && (!may_be_json_document(body)
                    || is_opaque_grpc_web_framing(
                        headers.get("content-type").map(String::as_str),
                        body,
                    ))
            {
                return PluginResult::Continue;
            }
            if self.has_unsupported_charset(BodyScope::Declared, headers) {
                return self.handle_unsupported_charset(ctx);
            }
        }

        if body.len() > self.max_scan_bytes {
            return self.handle_oversize_body(ctx, body.len());
        }

        // Fast path: if `before_proxy` already scanned these exact bytes and
        // proved them clean (zero PII matches, valid UTF-8, unambiguous JSON),
        // skip the duplicate duplicate-key scan, JSON DOM parse, and RegexSet
        // walk in the final-body phase.
        if !deferred
            && let Some((expected, is_streaming)) = ctx.plugin_state_opt_mut().and_then(|state| {
                state
                    .ai_prompt_shield_clean_hashes
                    .remove(&self.instance_id)
            })
            && expected == crate::fips::approved::Sha256::digest(body)
        {
            if is_streaming {
                ctx.metadata
                    .insert("ai_request_streaming".to_string(), "true".to_string());
            }
            return PluginResult::Continue;
        }

        let Ok(body_text) = std::str::from_utf8(body) else {
            if deferred {
                return self.handle_uninspectable_deferred_body(ctx, "non_utf8_body");
            }
            // A non-UTF-8 declared-JSON body (UTF-16 / UTF-32, a UTF-16 BOM,
            // Latin-1) may be decoded by a lenient upstream into content this
            // shield never inspected. `mcp_arguments` takes its unparseable-body
            // path; the ordinary modes refuse it as uninspectable, which is the
            // verdict `before_proxy` already reached when the proxy recorded the
            // body without a UTF-8 view.
            if self.scan_mode == ScanMode::McpArguments {
                return self.handle_unparseable_mcp_body(ctx);
            }
            return self.handle_uninspectable_body(ctx, "non_utf8_body");
        };
        // The backend receives exactly these bytes, so they must be one
        // unambiguous document (see the matching screen in `before_proxy`).
        // This is also the first screen a deferred compressed body gets.
        if ctx.json_scan_memo.ambiguity_str(body_text).is_some() {
            return self.handle_ambiguous_body(ctx);
        }
        let json = match serde_json::from_str::<Value>(body_text) {
            Ok(json) => json,
            Err(_) => {
                if deferred {
                    return self.handle_uninspectable_deferred_body(ctx, "malformed_json");
                }
                // `mcp_arguments` applies exactly the `before_proxy` test — an
                // empty bridged body or one not recognizable as a document that
                // could carry a `tools/call` continues; one that may is refused.
                // The ordinary modes apply the `before_proxy` disposition too: an
                // all-whitespace body continues, all-mode reject/warn report raw
                // PII by name, and anything else is uninspectable.
                return match self.scan_mode {
                    ScanMode::McpArguments => {
                        if mcp_body_may_carry_tool_call(body) {
                            self.handle_unparseable_mcp_body(ctx)
                        } else {
                            PluginResult::Continue
                        }
                    }
                    ScanMode::All | ScanMode::Content => {
                        if is_json_whitespace_only(body) {
                            return PluginResult::Continue;
                        }
                        let detected = self.detect_pii_raw_fallback(body_text);
                        if detected.is_empty() {
                            self.handle_uninspectable_body(ctx, "malformed_json")
                        } else {
                            self.decide_final_request_body(ctx, detected)
                        }
                    }
                };
            }
        };

        if json.get("stream").and_then(Value::as_bool) == Some(true) {
            ctx.metadata
                .insert("ai_request_streaming".to_string(), "true".to_string());
        }

        let detected = match self.scan_mode {
            ScanMode::All => self.detect_pii_all_mode(&json, body_text),
            ScanMode::Content => self.detect_pii_content_mode(&json),
            ScanMode::McpArguments => self.detect_pii_mcp_arguments(&json),
        };
        self.decide_final_request_body(ctx, detected)
    }

    /// Rewrite the wire body for a `redact` instance.
    ///
    /// Method scope is decided here, from `ctx.method`, and NOT from
    /// `should_buffer_request_body`: another body plugin can force a request
    /// onto the buffered path, and the shared transform loop then visits every
    /// `modifies_request_body` plugin regardless of which one asked for the
    /// buffer. Without this check, adding an unrelated body rule to a route
    /// would silently extend the shield's rewrites to methods the same
    /// configuration otherwise leaves untouched.
    async fn transform_request_body_with_context(
        &self,
        ctx: &mut RequestContext,
        body: &[u8],
        content_type: Option<&str>,
        request_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        if !self.method_in_scope(&ctx.method) {
            return None;
        }
        // A later compression plugin may already have stripped the encoding
        // header in `before_proxy` even though its body transform has not run
        // yet. The instance marker is therefore the authoritative signal that
        // these bytes are still the deferred encoded representation.
        if ctx.metadata.contains_key(&self.deferred_compressed_marker) {
            return None;
        }
        self.redact_wire_body(body, content_type, request_headers)
    }

    async fn transform_request_body(
        &self,
        body: &[u8],
        content_type: Option<&str>,
        request_headers: &std::collections::HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        // No `RequestContext` here. Require the explicit method marker the
        // context-free body-transform callers supply, so this compatibility
        // variant applies exactly the same JSON `POST` scope as the
        // context-aware one above rather than guessing it. Production HTTP
        // paths use the context-aware variant.
        if !request_headers
            .get(":method")
            .is_some_and(|method| self.method_in_scope(method))
        {
            return None;
        }
        self.redact_wire_body(body, content_type, request_headers)
    }
}

impl AiPromptShield {
    /// Shared body-rewrite path for both `transform_request_body` variants,
    /// entered only once the caller has proven the documented JSON `POST` scope.
    fn redact_wire_body(
        &self,
        body: &[u8],
        content_type: Option<&str>,
        request_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        if self.action != ShieldAction::Redact {
            return None;
        }

        // Never rewrite native gRPC (or, in `mcp_arguments`, a media type the
        // gateway does not admit). A sniffed body (an untranslated gRPC-Web
        // label included) is rewritten only when it parses as JSON, which
        // `apply_redaction_in_place` decides; genuine frames never do.
        if let Some(ct) = content_type
            && self.body_scope(Some(ct)) == BodyScope::Out
        {
            return None;
        }

        if has_non_identity_content_encoding(request_headers) {
            return None;
        }

        if body.len() > self.max_scan_bytes {
            return None;
        }

        let body_str = std::str::from_utf8(body).ok()?;
        match self.apply_redaction_in_place(body_str) {
            // Fully redacted, or best-effort on a body whose residual PII lives
            // somewhere a token rewrite can't reach. `before_proxy` runs first
            // and already rejects the `Incomplete` case, so in normal flow this
            // path only sees fully-redacted bodies; emitting the best-effort
            // body here is a defensive backstop that still strips every PII the
            // walker *can* remove and never forwards the original bytes.
            RedactionOutcome::Redacted(json) | RedactionOutcome::Incomplete(json) => {
                serde_json::to_vec(&json).ok()
            }
            // Re-serializing the document could change an id the peer uses to
            // correlate the response; never emit even a partially redacted body.
            RedactionOutcome::IdNotRoundTrippable
            | RedactionOutcome::ProgressTokenNotRoundTrippable
            | RedactionOutcome::UninspectableMcpRequest => None,
            // Redaction could not complete inside its output/work allowance. The
            // partially rewritten document is discarded rather than forwarded;
            // the wire bytes are left alone so `on_final_request_body` sees the
            // same unredacted PII and rejects before dispatch. `before_proxy`
            // already refused this request in the ordinary flow.
            RedactionOutcome::BudgetExceeded => None,
            // No PII to redact (or body not parseable / over the size cap):
            // leave the wire body unchanged.
            RedactionOutcome::NoChange => None,
        }
    }
}

fn optional_string<'a>(config: &'a Value, field: &'static str) -> Result<Option<&'a str>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    value
        .as_str()
        .map(Some)
        .ok_or_else(|| format!("ai_prompt_shield: `{field}` must be a string"))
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
        .ok_or_else(|| format!("ai_prompt_shield: `{field}` must be an array"))
}

fn optional_string_vec(config: &Value, field: &'static str) -> Result<Option<Vec<String>>, String> {
    let Some(values) = optional_array(config, field)? else {
        return Ok(None);
    };
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let Some(value) = value.as_str() else {
            return Err(format!(
                "ai_prompt_shield: `{field}` must contain only strings"
            ));
        };
        out.push(value.to_string());
    }
    Ok(Some(out))
}

fn optional_string_array(
    config: &Value,
    field: &'static str,
) -> Result<Option<HashSet<String>>, String> {
    optional_string_vec(config, field)
        .map(|values| values.map(|values| values.into_iter().collect()))
}

/// Render one pattern's redaction placeholder from the configured template and
/// bound the RESULT, not the template: a template may repeat `{type}`, so the
/// rendered replacement — the string every match re-emits — is what has to stay
/// bounded (`MAX_REDACTION_PLACEHOLDER_BYTES`).
fn render_placeholder(template: &str, name: &str) -> Result<String, String> {
    let placeholder = template.replace("{type}", name);
    if placeholder.len() > MAX_REDACTION_PLACEHOLDER_BYTES {
        return Err(format!(
            "ai_prompt_shield: `redaction_placeholder` rendered for pattern {name:?} must be <= {MAX_REDACTION_PLACEHOLDER_BYTES} UTF-8 bytes"
        ));
    }
    Ok(placeholder)
}

/// Inclusive upper bound of the supported numeric domain for published
/// `integer` config fields: 2^53 − 1.
///
/// The bound is not `u64::MAX` on purpose. JSON Schema treats a mathematically
/// integral number as an integer however it is spelled, and a JSON number that
/// does not fit an unsigned 64-bit slot is carried as an `f64` — where
/// `u64::MAX` and 2^64 round to the SAME value. A `u64::MAX` ceiling would
/// therefore be a bound the published component cannot actually enforce, which
/// is the schema/runtime disagreement this domain exists to remove. Every
/// integer at or below 2^53 − 1 is exact in every JSON number representation,
/// so schema validation and admission reach the same verdict for every input.
/// As a body-scan ceiling it is ~8 PiB — far beyond any request.
const MAX_CONFIG_INTEGER: u64 = 9_007_199_254_740_991;

/// Parse a published `integer` config value that must be greater than zero and
/// within [`MAX_CONFIG_INTEGER`].
///
/// A mathematically integral number is the same published integer however it is
/// spelled, so `1024` and `1024.0` are both accepted. A fractional, negative,
/// non-finite, or out-of-range number is not an integer under that contract and
/// is rejected rather than silently truncated by a lossy cast.
fn optional_positive_usize(config: &Value, field: &'static str) -> Result<Option<usize>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    let type_error = format!(
        "ai_prompt_shield: `{field}` must be an integer between 1 and {MAX_CONFIG_INTEGER}"
    );
    let Value::Number(number) = value else {
        return Err(type_error);
    };
    let value = match number.as_u64() {
        Some(value) => value,
        None => {
            // Not held as an unsigned integer: accept only a mathematically
            // integral, in-range decimal spelling. `MAX_CONFIG_INTEGER as f64`
            // is exact, so this comparison — and the cast after it — lose
            // nothing.
            match number.as_f64() {
                Some(float)
                    if float.is_finite()
                        && float.fract() == 0.0
                        && float >= 0.0
                        && float <= MAX_CONFIG_INTEGER as f64 =>
                {
                    float as u64
                }
                _ => return Err(type_error),
            }
        }
    };
    if value == 0 {
        return Err(format!(
            "ai_prompt_shield: `{field}` must be greater than zero"
        ));
    }
    if value > MAX_CONFIG_INTEGER {
        return Err(type_error);
    }
    usize::try_from(value)
        .map(Some)
        .map_err(|_| format!("ai_prompt_shield: `{field}` is too large for this platform"))
}

/// Collect every decoded JSON token for `ScanMode::All` detection so the
/// decoded walker matches the coverage of the original raw-body scan, except
/// for the same preserved top-level structural scalars the redactor exempts.
///
/// Serde has already resolved `\uXXXX` and other JSON string escapes here, so
/// detection sees the same text the backend LLM will receive after parsing.
///
/// Collected, mirroring the raw-body scan this replaced:
/// - String values (borrowed `&str`).
/// - Object keys (borrowed `&str`) — e.g. `{"a@b.com":"allowed"}`, whose key
///   the raw scan caught but a values-only walk would drop.
/// - Numeric scalars, stringified to owned `String` — e.g. a numeric SSN
///   `{"ssn":123456789}` or credit-card number, which a `&str`-only walk
///   cannot see. Numbers are the load-bearing scalar case for PII.
///
/// Booleans and null are intentionally skipped: their canonical forms
/// (`true`/`false`/`null`) carry no PII, so collecting them would only add
/// noise. The walker yields `Cow<str>` (`Borrowed` for strings/keys,
/// `Owned` for stringified numbers) so number text can be included without
/// allocating for the common string case.
fn collect_json_strings<'a>(value: &'a Value, texts: &mut Vec<Cow<'a, str>>, top_level: bool) {
    match value {
        Value::String(s) => texts.push(Cow::Borrowed(s.as_str())),
        Value::Number(n) => texts.push(Cow::Owned(n.to_string())),
        Value::Array(items) => {
            for item in items {
                collect_json_strings(item, texts, false);
            }
        }
        Value::Object(map) => {
            for (key, value) in map {
                texts.push(Cow::Borrowed(key.as_str()));
                if top_level && should_preserve_top_level_scalar(key, value) {
                    continue;
                }
                collect_json_strings(value, texts, false);
            }
        }
        // Bool / Null carry no PII; deliberately dropped.
        _ => {}
    }
}

/// Test whether an ordered match range lies wholly inside one of a sorted,
/// non-overlapping set of ranges. `span_index` only moves forward, so callers
/// can process ordered regex matches in O(matches + spans).
fn match_is_inside_ordered_span(
    matched: Range<usize>,
    spans: &[Range<usize>],
    span_index: &mut usize,
) -> bool {
    while spans
        .get(*span_index)
        .is_some_and(|span| span.end < matched.start)
    {
        *span_index += 1;
    }
    spans
        .get(*span_index)
        .is_some_and(|span| span.start <= matched.start && matched.end <= span.end)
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

/// Return the byte offset immediately after a JSON string beginning at `start`.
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

/// Return the byte offset immediately after one valid JSON value. The caller
/// invokes this only after `serde_json` parsed the complete body, so malformed
/// nesting conservatively returns `None` and disables the exclusion.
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

/// Locate the exact raw byte ranges of preserved scalar values held directly
/// by the root object. Keeping these offsets in the original serialization lets
/// all-mode detection retain whitespace-sensitive contextual custom patterns
/// while ignoring incidental built-in matches wholly inside exempt values.
fn collect_preserved_top_level_scalar_spans(raw: &str, json: &Value) -> Vec<Range<usize>> {
    if !json.is_object() {
        return Vec::new();
    }

    let bytes = raw.as_bytes();
    let mut index = skip_json_whitespace(bytes, 0);
    if bytes.get(index) != Some(&b'{') {
        return Vec::new();
    }
    index += 1;
    let mut spans = Vec::new();

    loop {
        index = skip_json_whitespace(bytes, index);
        if bytes.get(index) == Some(&b'}') {
            break;
        }

        let key_start = index;
        let Some(key_end) = json_string_end(bytes, key_start) else {
            return Vec::new();
        };
        let Some(raw_key) = raw.get(key_start..key_end) else {
            return Vec::new();
        };
        let key: Cow<'_, str> = if raw_key.as_bytes().contains(&b'\\') {
            let Ok(decoded) = serde_json::from_str::<String>(raw_key) else {
                return Vec::new();
            };
            Cow::Owned(decoded)
        } else {
            let Some(unquoted) = raw_key.get(1..raw_key.len().saturating_sub(1)) else {
                return Vec::new();
            };
            Cow::Borrowed(unquoted)
        };

        index = skip_json_whitespace(bytes, key_end);
        if bytes.get(index) != Some(&b':') {
            return Vec::new();
        }
        index = skip_json_whitespace(bytes, index + 1);
        let value_start = index;
        let Some(value_end) = json_value_end(bytes, value_start) else {
            return Vec::new();
        };

        if (STRUCTURAL_KEYS.contains(&key.as_ref())
            || NUMERIC_LLM_PARAMETER_KEYS.contains(&key.as_ref()))
            && let Some(raw_value) = raw.get(value_start..value_end)
            && let Ok(value) = serde_json::from_str::<Value>(raw_value)
            && should_preserve_top_level_scalar(key.as_ref(), &value)
        {
            spans.push(value_start..value_end);
        }

        index = skip_json_whitespace(bytes, value_end);
        match bytes.get(index) {
            Some(b',') => index += 1,
            Some(b'}') => break,
            _ => return Vec::new(),
        }
    }

    spans
}

/// Scan a raw JSON body and return the byte spans of every *rewritable* value —
/// string VALUES (quotes included) and number literals — while excluding object
/// KEY spans and all structural punctuation/whitespace.
///
/// `redact_json_strings` rewrites string values and numeric scalars in place but
/// cannot rewrite a key name (renaming keys risks collisions and reorders the
/// document; key-PII is instead caught by the post-redaction residual re-scan).
/// `original_has_unredactable_contextual_match` uses these spans to decide
/// removability by BYTE-SPAN containment rather than decoded-substring presence:
/// a raw regex match is rewritable only if it lies entirely inside one value
/// span. A match that overlaps a key, a `:`/`,` separator, container brackets,
/// or inter-token whitespace lands outside every span and is treated as
/// unredactable — which a decoded-substring test could not distinguish, since an
/// unrelated value may contain the same text as a structural match.
///
/// This is a forward single-pass scanner over the raw bytes (the body already
/// parsed as valid JSON upstream, so it is well-formed). Strings honor `\\`
/// escapes so an escaped quote does not end the span prematurely. In an object,
/// the string immediately after `{` or `,` is a KEY (its span is skipped); the
/// value after `:` — and every array element and the root token — is a VALUE.
fn collect_json_value_spans(raw: &str) -> Vec<std::ops::Range<usize>> {
    /// What the next encountered value token represents in the current context.
    #[derive(Clone, Copy, PartialEq)]
    enum Expect {
        /// Object key position (after `{` or `,` inside an object).
        Key,
        /// Value position (after `:`, an array element, or the root token).
        Value,
    }
    let bytes = raw.as_bytes();
    let mut spans: Vec<std::ops::Range<usize>> = Vec::new();
    // Stack of `true` for object contexts, `false` for array contexts. Drives
    // whether `,` returns us to a Key (object) or a Value (array) expectation.
    let mut in_object: Vec<bool> = Vec::new();
    // Root token is a value; inside an object the first token is a key.
    let mut expect = Expect::Value;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                in_object.push(true);
                expect = Expect::Key;
                i += 1;
            }
            b'[' => {
                in_object.push(false);
                expect = Expect::Value;
                i += 1;
            }
            b'}' | b']' => {
                in_object.pop();
                i += 1;
            }
            b':' => {
                // Object key/value separator: the next token is a VALUE.
                expect = Expect::Value;
                i += 1;
            }
            b',' => {
                // Next token: a key in an object, a value in an array.
                expect = match in_object.last() {
                    Some(true) => Expect::Key,
                    _ => Expect::Value,
                };
                i += 1;
            }
            b'"' => {
                // Scan to the closing quote, skipping `\\`-escaped bytes.
                let start = i;
                let mut j = i + 1;
                while j < bytes.len() {
                    match bytes[j] {
                        b'\\' => j += 2, // escape consumes the next byte
                        b'"' => {
                            j += 1;
                            break;
                        }
                        _ => j += 1,
                    }
                }
                // Only VALUE strings are rewritable; KEY strings are not.
                if expect == Expect::Value {
                    spans.push(start..j.min(bytes.len()));
                }
                i = j;
            }
            // Number literal (rewritable only in value position). serde accepts
            // a leading `-`; scan the contiguous numeric run.
            b'-' | b'0'..=b'9' if expect == Expect::Value => {
                let start = i;
                let mut j = i + 1;
                while j < bytes.len()
                    && matches!(bytes[j], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                {
                    j += 1;
                }
                spans.push(start..j);
                i = j;
            }
            // Whitespace and literal scalars (true/false/null) carry no
            // rewritable PII span; advance past them.
            _ => i += 1,
        }
    }
    spans
}

fn should_preserve_top_level_scalar(key: &str, value: &Value) -> bool {
    if STRUCTURAL_KEYS.contains(&key) {
        return value.is_string() || value.is_number();
    }
    NUMERIC_LLM_PARAMETER_KEYS.contains(&key) && value.is_number()
}

fn raw_value_is_removable_by_value_redactor(
    raw: &str,
    pattern: &PiiPattern,
    span: &std::ops::Range<usize>,
) -> bool {
    let Some(raw_value) = raw.get(span.clone()) else {
        return false;
    };

    match serde_json::from_str::<Value>(raw_value) {
        Ok(Value::String(decoded)) => pattern.regex.is_match(&decoded),
        Ok(Value::Number(number)) => pattern.regex.is_match(&number.to_string()),
        _ => false,
    }
}

/// Collect scannable prompt text from a top-level LLM field that may be a
/// string, an array of strings, or an array of `{type:"text", text:"..."}`
/// content parts (e.g. `prompt`, `input`, `system`). Pushes borrowed `&str`
/// slices onto `texts`. Non-text array entries are ignored.
/// Text content-part `type` values across the major LLM APIs. The OpenAI Chat
/// API and Anthropic Messages API use `text`; the OpenAI Responses API uses
/// `input_text` (request) and `output_text` (response).
fn is_text_content_part_type(part_type: &str) -> bool {
    matches!(part_type, "text" | "input_text" | "output_text")
}

/// The model-visible prompt text of one content part / content block, or `None`
/// when the part carries none.
///
/// A part that *declares* a string `type` must declare a text one
/// ([`is_text_content_part_type`]), which keeps `tool_use`, `image`,
/// `image_url`, `reasoning`, and `tool_result` blocks out of THIS gate exactly
/// as before. (A `tool_result` block carries no `text` of its own; its nested
/// `content` is picked up separately by
/// [`collect_content_block_nested_text`].) A part with **no** `type`
/// discriminator is accepted when it
/// carries a string `text`: Amazon Bedrock Converse sends
/// `messages[].content[]` as bare `{"text": "..."}` blocks and Google Gemini
/// sends `parts[]` as bare `{"text": "..."}` entries, so gating on a
/// discriminator those providers never emit left their entire prompt
/// unscanned. `text` must be a string — a non-string `text` is not prompt text
/// and is never scanned or rewritten.
///
/// A part whose `type` is present but not a string is treated as undeclared and
/// scanned: the fail-closed direction, so a malformed discriminator cannot be
/// used to hide prompt text from the shield.
///
/// Bounded to the part itself: nothing here recurses into nested arrays, so a
/// deeply nested body cannot drive unbounded work.
fn text_content_part_text(part: &Value) -> Option<&str> {
    match part.get("type") {
        // A declared, recognized non-text block type: skip, as before.
        Some(Value::String(part_type)) if !is_text_content_part_type(part_type) => None,
        _ => part.get("text").and_then(Value::as_str),
    }
}

/// Rewrite one content part's `text` through `redact`, returning whether the
/// value was a text-bearing content part at all.
///
/// The `true`/`false` verdict is exactly [`text_content_part_text`]'s
/// `Some`/`None`, so the redactor can never treat a part as non-text that the
/// detector scanned as text (which would be a fail-open bypass: PII reported
/// as redacted but forwarded). A part whose text needs no rewrite still
/// reports `true` — it was scanned, it just had nothing to change.
fn redact_content_part_text(part: &mut Value, redact: &impl Fn(&str) -> String) -> bool {
    let replacement = match text_content_part_text(part) {
        None => return false,
        Some(text) => {
            let redacted = redact(text);
            (redacted != text).then_some(redacted)
        }
    };
    if let Some(redacted) = replacement
        && let Some(object) = part.as_object_mut()
    {
        object.insert("text".to_string(), Value::String(redacted));
    }
    true
}

/// Model-visible text a content block carries somewhere other than its own
/// `text` — the shapes [`text_content_part_text`] deliberately answers `None`
/// for because the block is not itself a text part:
///
/// * Amazon Bedrock Converse `{"toolResult": {"content": [{"text": "..."}]}}`
/// * Anthropic `{"type": "tool_result", "content": <string | [parts]>}`
/// * Amazon Bedrock Converse `{"guardContent": {"text": {"text": "..."}}}`,
///   and the flat `{"guardContent": {"text": "..."}}` spelling — either
///   reaches the model, so reading only one leaves the other unscanned.
/// * Amazon Bedrock Converse `{"toolUse": {"toolUseId", "name", "input"}}` —
///   the untyped union spelling of a tool call, whose `input` arguments are
///   replayed to the model on the next turn and are often the largest text in
///   it. Only `input` is scanned: the sibling `toolUseId`/`name` fields are
///   call plumbing, not prose.
/// * Anthropic `{"type": "tool_use" | "server_tool_use" | "mcp_tool_use",
///   "id", "name", "input"}` — the same tool call in the typed spelling. Only
///   `input` is read, through the same bounded argument walk; the block's own
///   `text` (it has none in the documented shape) stays outside scanning like
///   any other declared non-text block.
///
/// Tool-result content is text the model reads verbatim from a third party,
/// which is exactly where a smuggled payload hides; the sibling
/// `ai_semantic_firewall` reads the same two spellings, so leaving them out
/// here made the shield the weaker of the pair on identical bodies. The block
/// inherits its enclosing message's `role`, so `exclude_roles` filters it
/// exactly like that message's own text — this is called only for a message
/// the role filter already admitted.
///
/// Bounded to one level below the block: an array element contributes its own
/// string or `text`, and nothing recurses, so a chained tool result cannot
/// drive unbounded work. Tool arguments are the one shape read deeper, because
/// an arguments object is arbitrary operator/model-shaped JSON with no fixed
/// member; that traversal is bounded by [`collect_tool_argument_text`]. The
/// mutating counterpart is [`redact_content_block_nested_text`].
fn collect_content_block_nested_text<'a>(block: &'a Value, texts: &mut Vec<&'a str>) {
    if let Some(tool_result) = block.get("toolResult") {
        collect_tool_result_content_text(tool_result.get("content"), texts);
    } else if block.get("type").and_then(Value::as_str) == Some("tool_result") {
        collect_tool_result_content_text(block.get("content"), texts);
    } else if let Some(text) = block.get("guardContent").and_then(guard_content_text) {
        texts.push(text);
    } else if let Some(input) = block
        .get("toolUse")
        .and_then(|tool_use| tool_use.get("input"))
    {
        collect_tool_argument_text(input, texts, 0);
    } else if is_anthropic_tool_use_block(block)
        && let Some(input) = block.get("input")
    {
        collect_tool_argument_text(input, texts, 0);
    }
}

/// Whether a content block is an Anthropic tool call (`tool_use`, or the
/// server-executed `server_tool_use` / `mcp_tool_use` spellings), whose `input`
/// arguments are replayed to the model on the next turn.
fn is_anthropic_tool_use_block(block: &Value) -> bool {
    matches!(
        block.get("type").and_then(Value::as_str),
        Some("tool_use" | "server_tool_use" | "mcp_tool_use")
    )
}

/// OpenAI Chat Completions `messages[].tool_calls[].function.arguments` and the
/// legacy `messages[].function_call.arguments` of one message. A client replays
/// the assistant's earlier calls in its history, so those arguments are
/// model-visible on the next turn. The documented spelling is a JSON-encoded
/// string, scanned as opaque text; an object spelling (Ollama and several
/// OpenAI-compatible servers) goes through the bounded argument walk. Function
/// names and call ids are plumbing and are not read. The mutating counterpart
/// is [`redact_message_tool_call_arguments`].
fn collect_message_tool_call_arguments<'a>(message: &'a Value, texts: &mut Vec<&'a str>) {
    if let Some(calls) = message.get("tool_calls").and_then(Value::as_array) {
        for call in calls {
            if let Some(arguments) = call
                .get("function")
                .and_then(|function| function.get("arguments"))
            {
                collect_tool_argument_text(arguments, texts, 0);
            }
        }
    }
    if let Some(arguments) = message
        .get("function_call")
        .and_then(|function| function.get("arguments"))
    {
        collect_tool_argument_text(arguments, texts, 0);
    }
}

/// Mutable mirror of [`collect_message_tool_call_arguments`].
fn redact_message_tool_call_arguments(message: &mut Value, redact: &impl Fn(&str) -> String) {
    if let Some(calls) = message.get_mut("tool_calls").and_then(Value::as_array_mut) {
        for call in calls.iter_mut() {
            if let Some(arguments) = call
                .get_mut("function")
                .and_then(|function| function.get_mut("arguments"))
            {
                redact_tool_argument_text(arguments, redact, 0);
            }
        }
    }
    if let Some(arguments) = message
        .get_mut("function_call")
        .and_then(|function| function.get_mut("arguments"))
    {
        redact_tool_argument_text(arguments, redact, 0);
    }
}

/// How deep [`collect_tool_argument_text`] descends into a tool-arguments
/// value. Arguments follow the tool's own JSON Schema, so unlike every other
/// block shape here they have no fixed member to read; a fixed ceiling keeps
/// the request-path cost bounded without letting a shallow nest hide prose.
/// Provider argument schemas are flat to a handful of levels, so 8 is well
/// clear of real traffic while a hostile body cannot drive unbounded work.
const MAX_TOOL_ARGUMENT_DEPTH: usize = 8;

/// Every string leaf of a tool-arguments value, down to
/// [`MAX_TOOL_ARGUMENT_DEPTH`].
///
/// Member *names* are not scanned: they are the tool's schema, not
/// operator-supplied prose, and the redactor cannot rewrite a key without
/// changing the arguments the provider receives. The mutating counterpart is
/// [`redact_tool_argument_text`], which walks the identical shape at the
/// identical depth so detection and redaction cannot drift.
fn collect_tool_argument_text<'a>(value: &'a Value, texts: &mut Vec<&'a str>, depth: usize) {
    match value {
        Value::String(text) => texts.push(text.as_str()),
        Value::Array(items) if depth < MAX_TOOL_ARGUMENT_DEPTH => {
            for item in items {
                collect_tool_argument_text(item, texts, depth + 1);
            }
        }
        Value::Object(object) if depth < MAX_TOOL_ARGUMENT_DEPTH => {
            for member in object.values() {
                collect_tool_argument_text(member, texts, depth + 1);
            }
        }
        _ => {}
    }
}

/// Mutable mirror of [`collect_tool_argument_text`], rewriting exactly the same
/// string leaves at the same depth.
fn redact_tool_argument_text(value: &mut Value, redact: &impl Fn(&str) -> String, depth: usize) {
    match value {
        Value::String(text) => redact_string_in_place(text, redact),
        Value::Array(items) if depth < MAX_TOOL_ARGUMENT_DEPTH => {
            for item in items.iter_mut() {
                redact_tool_argument_text(item, redact, depth + 1);
            }
        }
        Value::Object(object) if depth < MAX_TOOL_ARGUMENT_DEPTH => {
            for member in object.values_mut() {
                redact_tool_argument_text(member, redact, depth + 1);
            }
        }
        _ => {}
    }
}

/// Redact every string [`collect_content_block_nested_text`] scans, so
/// Content-mode detection and redaction cannot drift on tool-result, guarded,
/// or tool-argument text (an asymmetry there is a fail-open bypass: the PII
/// reported removed while the provider receives the original block).
fn redact_content_block_nested_text(block: &mut Value, redact: &impl Fn(&str) -> String) {
    if let Some(tool_result) = block.get_mut("toolResult") {
        redact_tool_result_content_text(tool_result.get_mut("content"), redact);
        return;
    }
    if block.get("type").and_then(Value::as_str) == Some("tool_result") {
        redact_tool_result_content_text(block.get_mut("content"), redact);
        return;
    }
    if let Some(guard_content) = block.get_mut("guardContent") {
        redact_guard_content_text(guard_content, redact);
        return;
    }
    if let Some(input) = block
        .get_mut("toolUse")
        .and_then(|tool_use| tool_use.get_mut("input"))
    {
        redact_tool_argument_text(input, redact, 0);
        return;
    }
    if is_anthropic_tool_use_block(block)
        && let Some(input) = block.get_mut("input")
    {
        redact_tool_argument_text(input, redact, 0);
    }
}

/// The text payload of a tool-result block: a bare string, or an array whose
/// elements each contribute their own string or `text`. One level, never
/// recursive — matching the bound `ai_semantic_firewall`'s
/// `extract_tool_result_content` keeps.
fn collect_tool_result_content_text<'a>(content: Option<&'a Value>, texts: &mut Vec<&'a str>) {
    match content {
        Some(Value::String(text)) => texts.push(text.as_str()),
        Some(Value::Array(items)) => {
            for item in items {
                match item {
                    Value::String(text) => texts.push(text.as_str()),
                    Value::Object(object) => {
                        if let Some(text) = object.get("text").and_then(Value::as_str) {
                            texts.push(text);
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

/// Mutable mirror of [`collect_tool_result_content_text`], visiting exactly the
/// same strings in the same order.
fn redact_tool_result_content_text(content: Option<&mut Value>, redact: &impl Fn(&str) -> String) {
    match content {
        Some(Value::String(text)) => redact_string_in_place(text, redact),
        Some(Value::Array(items)) => {
            for item in items.iter_mut() {
                match item {
                    Value::String(text) => redact_string_in_place(text, redact),
                    Value::Object(object) => redact_object_string_field(object, "text", redact),
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

/// The guarded text of a Bedrock Converse `guardContent` block, under both the
/// nested (`{"text": {"text": "..."}}`) and flat (`{"text": "..."}`)
/// spellings. Mirrors the sibling `ai_semantic_firewall`'s
/// `extract_guard_content_text`.
fn guard_content_text(guard_content: &Value) -> Option<&str> {
    match guard_content.get("text") {
        Some(Value::String(text)) => Some(text.as_str()),
        Some(Value::Object(object)) => object.get("text").and_then(Value::as_str),
        _ => None,
    }
}

/// Mutable mirror of [`guard_content_text`], rewriting whichever of the two
/// spellings the block used.
fn redact_guard_content_text(guard_content: &mut Value, redact: &impl Fn(&str) -> String) {
    match guard_content.get_mut("text") {
        Some(Value::String(text)) => redact_string_in_place(text, redact),
        Some(Value::Object(object)) => redact_object_string_field(object, "text", redact),
        _ => {}
    }
}

/// Rewrite a `String` held in place, leaving it untouched when redaction is a
/// no-op so an unchanged body is never needlessly reallocated.
fn redact_string_in_place(text: &mut String, redact: &impl Fn(&str) -> String) {
    let redacted = redact(text.as_str());
    if redacted != *text {
        *text = redacted;
    }
}

/// Rewrite one string-valued field of a JSON object. A missing or non-string
/// value is left alone, matching the read side, which never scans one.
fn redact_object_string_field(
    object: &mut serde_json::Map<String, Value>,
    key: &str,
    redact: &impl Fn(&str) -> String,
) {
    let Some(text) = object.get(key).and_then(Value::as_str) else {
        return;
    };
    let redacted = redact(text);
    if redacted != text {
        object.insert(key.to_string(), Value::String(redacted));
    }
}

/// The model-visible payload of an OpenAI Responses function-result input item,
/// or `None` for anything else.
///
/// The Responses API supplies a tool's result as a top-level `input` item of
/// type `function_call_output` whose text lives under `output`, not `content`:
/// no other branch of the walkers reaches it, so the model read that text
/// verbatim while the shield never saw it. `output` is a JSON-encoded string in
/// the documented shape and an array of content items in the structured
/// spelling; both are handled by the shared tool-result traversal, which is
/// bounded to one level. The item carries no `role`, so `exclude_roles` does not
/// suppress it — third-party tool output is exactly where a smuggled value
/// hides, and there is no operator-authored role to exempt.
///
/// Any other `output` shape (an object, a number) contributes no text and is
/// left untouched by both the detector and the redactor, keeping them
/// symmetric.
fn function_call_output_payload(object: &serde_json::Map<String, Value>) -> Option<&Value> {
    if !is_function_call_output_item(object) {
        return None;
    }
    object.get("output")
}

/// Whether this object is an OpenAI Responses function-result input item. The
/// mutating walkers test the discriminator and then take `output` separately,
/// so the redactor never holds a borrow across the branch its read decided.
fn is_function_call_output_item(object: &serde_json::Map<String, Value>) -> bool {
    object.get("type").and_then(Value::as_str) == Some("function_call_output")
}

/// The `arguments` of an OpenAI Responses tool-call input item
/// (`{"type": "function_call", "call_id", "name", "arguments"}`), which the
/// client replays to the model on the next turn, or `None` for anything else.
/// Read through the bounded argument walk (a JSON-encoded string in the
/// documented shape); `name` and `call_id` are plumbing. Like the
/// function-result item it carries no `role`, so `exclude_roles` does not
/// suppress it.
fn function_call_arguments_payload(object: &serde_json::Map<String, Value>) -> Option<&Value> {
    if !is_function_call_item(object) {
        return None;
    }
    object.get("arguments")
}

/// Whether this object is an OpenAI Responses tool-call input item.
fn is_function_call_item(object: &serde_json::Map<String, Value>) -> bool {
    object.get("type").and_then(Value::as_str) == Some("function_call")
}

/// Collect scannable text from a top-level LLM content field
/// (`prompt`/`input`/`instructions`/`system`/`inputText`). Handles a plain
/// string, an array of strings, an array of content parts (see
/// [`text_content_part_text`]), the structured OpenAI Responses `input`
/// shape — an array of message objects `{role, content: <string | array of
/// parts>}` — by recursing into each message's `content`, and the Responses
/// function-result item (see [`function_call_output_payload`]).
fn collect_field_text<'a>(
    value: &'a Value,
    exclude_roles: &HashSet<String>,
    texts: &mut Vec<&'a str>,
) {
    match value {
        Value::String(s) => texts.push(s.as_str()),
        Value::Array(items) => {
            for item in items {
                match item {
                    Value::String(s) => texts.push(s.as_str()),
                    Value::Object(obj) => {
                        if let Some(text) = text_content_part_text(item) {
                            texts.push(text);
                        } else if let Some(output) = function_call_output_payload(obj) {
                            // Responses function-result item: model-visible text
                            // lives under `output`.
                            collect_tool_result_content_text(Some(output), texts);
                        } else if let Some(arguments) = function_call_arguments_payload(obj) {
                            // Responses tool-call item replayed in the history.
                            collect_tool_argument_text(arguments, texts, 0);
                        } else if let Some(content) = obj.get("content") {
                            if obj
                                .get("role")
                                .and_then(|r| r.as_str())
                                .is_some_and(|role| exclude_roles.contains(role))
                            {
                                continue;
                            }
                            // Message object `{role, content}` (structured
                            // Responses `input`): scan its content.
                            collect_field_text(content, exclude_roles, texts);
                        }
                    }
                    _ => {}
                }
            }
        }
        // A field that is itself a single message object `{role, content}`, or
        // a single Responses function-result item.
        Value::Object(obj) => {
            if let Some(output) = function_call_output_payload(obj) {
                collect_tool_result_content_text(Some(output), texts);
                return;
            }
            if let Some(arguments) = function_call_arguments_payload(obj) {
                collect_tool_argument_text(arguments, texts, 0);
                return;
            }
            if let Some(content) = obj.get("content") {
                if obj
                    .get("role")
                    .and_then(|r| r.as_str())
                    .is_some_and(|role| exclude_roles.contains(role))
                {
                    return;
                }
                collect_field_text(content, exclude_roles, texts);
            }
        }
        _ => {}
    }
}

/// Redact PII in a top-level LLM field that may be a string, an array of
/// strings, or an array of content parts (e.g. `prompt`, `input`,
/// `instructions`, `system`, `inputText`). Mirrors `collect_field_text` so
/// detection and redaction stay symmetric — anything scanned for PII is also
/// rewritten. Both sides gate content parts through
/// [`text_content_part_text`], so neither can drift from the other.
fn redact_field_text(
    value: &mut Value,
    exclude_roles: &HashSet<String>,
    redact: &impl Fn(&str) -> String,
) {
    match value {
        Value::String(s) => {
            let redacted = redact(s);
            if redacted != *s {
                *s = redacted;
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                if let Value::String(s) = item {
                    let redacted = redact(s);
                    if redacted != *s {
                        *s = redacted;
                    }
                    continue;
                }
                if !item.is_object() {
                    continue;
                }
                // A text-bearing content part (explicit `type`, or a Bedrock
                // Converse block that carries none) contributes its own `text`
                // and is never recursed into, matching `collect_field_text`.
                if redact_content_part_text(item, redact) {
                    continue;
                }
                let Some(obj) = item.as_object_mut() else {
                    continue;
                };
                // Mirrors `collect_field_text`: the Responses function-result
                // item is matched before the role filter, exactly as the
                // detector does, so the two cannot drift.
                if is_function_call_output_item(obj) {
                    redact_tool_result_content_text(obj.get_mut("output"), redact);
                    continue;
                }
                if is_function_call_item(obj)
                    && let Some(arguments) = obj.get_mut("arguments")
                {
                    redact_tool_argument_text(arguments, redact, 0);
                    continue;
                }
                if obj
                    .get("role")
                    .and_then(|r| r.as_str())
                    .is_some_and(|role| exclude_roles.contains(role))
                {
                    continue;
                }
                if let Some(content) = obj.get_mut("content") {
                    redact_field_text(content, exclude_roles, redact);
                }
            }
        }
        Value::Object(obj) => {
            if is_function_call_output_item(obj) {
                redact_tool_result_content_text(obj.get_mut("output"), redact);
                return;
            }
            if is_function_call_item(obj)
                && let Some(arguments) = obj.get_mut("arguments")
            {
                redact_tool_argument_text(arguments, redact, 0);
                return;
            }
            let excluded = obj
                .get("role")
                .and_then(|r| r.as_str())
                .is_some_and(|role| exclude_roles.contains(role));
            if !excluded && let Some(content) = obj.get_mut("content") {
                redact_field_text(content, exclude_roles, redact);
            }
        }
        _ => {}
    }
}

/// Visit every Google Gemini / Vertex `parts` array that carries model-visible
/// prompt text: each in-scope `contents[]` turn, plus the system instruction
/// under BOTH the JSON (`systemInstruction`) and proto (`system_instruction`)
/// casings — either reaches the model, so inspecting only one leaves the other
/// uninspected. Mirrors the dual-casing extraction the sibling
/// `ai_semantic_firewall` and `ai_request_guard` plugins already perform.
///
/// `exclude_roles` filters `contents[].role` the same way it filters
/// `messages[].role`, and suppresses the system instruction when `system` is
/// excluded — matching the `system` carve-out in [`CONTENT_SCAN_FIELDS`].
///
/// Read-only traversal shared by the fragment scan and the boundary-aware
/// cross-part scan; the mutating counterpart is [`redact_gemini_prompt_text`].
fn for_each_gemini_parts<'a>(
    json: &'a Value,
    exclude_roles: &HashSet<String>,
    visit: &mut impl FnMut(&'a [Value]),
) {
    if let Some(contents) = json.get("contents").and_then(Value::as_array) {
        for content in contents {
            if content
                .get("role")
                .and_then(Value::as_str)
                .is_some_and(|role| exclude_roles.contains(role))
            {
                continue;
            }
            if let Some(parts) = content.get("parts").and_then(Value::as_array) {
                visit(parts.as_slice());
            }
        }
    }
    if exclude_roles.contains("system") {
        return;
    }
    for key in ["systemInstruction", "system_instruction"] {
        if let Some(parts) = json
            .get(key)
            .and_then(|instruction| instruction.get("parts"))
            .and_then(Value::as_array)
        {
            visit(parts.as_slice());
        }
    }
}

/// Collect Gemini / Vertex prompt text for Content-mode scanning:
/// `contents[].parts[].text` (the provider's equivalent of
/// `messages[].content`) and `systemInstruction.parts[].text`. Gemini bodies
/// carry no `messages` array and none of the [`CONTENT_SCAN_FIELDS`], so
/// without this the whole prompt passed Content mode unscanned
/// (`ScanMode::All` already covered it via full-body recursion).
///
/// Bounded to one level per part, matching the sibling plugins' extraction: a
/// part contributes only its own `text` string and is never recursed into.
fn collect_gemini_prompt_text<'a>(
    json: &'a Value,
    exclude_roles: &HashSet<String>,
    texts: &mut Vec<&'a str>,
) {
    for_each_gemini_parts(json, exclude_roles, &mut |parts| {
        for part in parts {
            if let Some(text) = text_content_part_text(part) {
                texts.push(text);
                continue;
            }
            // A model turn's `functionCall` is replayed with its `args`; read
            // both the JSON and proto casings, like the system instruction.
            for key in GEMINI_FUNCTION_CALL_KEYS {
                if let Some(args) = part.get(key).and_then(|call| call.get("args")) {
                    collect_tool_argument_text(args, texts, 0);
                }
            }
        }
    });
}

/// The JSON (`functionCall`) and proto (`function_call`) casings of a Gemini
/// tool-call part. Either reaches the model, so both are read.
const GEMINI_FUNCTION_CALL_KEYS: [&str; 2] = ["functionCall", "function_call"];

/// Redact PII in every Gemini / Vertex prompt part scanned by
/// [`collect_gemini_prompt_text`], keeping Content-mode detection and
/// redaction symmetric. Without this, Redact mode would report the PII removed
/// while forwarding the original `parts[].text` unchanged (a fail-open
/// bypass). The traversal — both casings, the same `exclude_roles` filtering,
/// one level per part — is the mutable mirror of [`for_each_gemini_parts`].
fn redact_gemini_prompt_text(
    json: &mut Value,
    exclude_roles: &HashSet<String>,
    redact: &impl Fn(&str) -> String,
) {
    if let Some(contents) = json.get_mut("contents").and_then(Value::as_array_mut) {
        for content in contents.iter_mut() {
            if content
                .get("role")
                .and_then(Value::as_str)
                .is_some_and(|role| exclude_roles.contains(role))
            {
                continue;
            }
            redact_parts_text(content.get_mut("parts"), redact);
        }
    }
    if exclude_roles.contains("system") {
        return;
    }
    for key in ["systemInstruction", "system_instruction"] {
        if let Some(instruction) = json.get_mut(key) {
            redact_parts_text(instruction.get_mut("parts"), redact);
        }
    }
}

/// Redact the `text` of each element of a Gemini-style `parts` array, gated by
/// the same [`text_content_part_text`] contract the scan uses.
fn redact_parts_text(parts: Option<&mut Value>, redact: &impl Fn(&str) -> String) {
    let Some(parts) = parts.and_then(Value::as_array_mut) else {
        return;
    };
    for part in parts.iter_mut() {
        if redact_content_part_text(part, redact) {
            continue;
        }
        for key in GEMINI_FUNCTION_CALL_KEYS {
            if let Some(args) = part.get_mut(key).and_then(|call| call.get_mut("args")) {
                redact_tool_argument_text(args, redact, 0);
            }
        }
    }
}

/// All Azure OpenAI "On Your Data" data-source items, across BOTH the GA
/// snake_case `data_sources` and the original extensions-API camelCase
/// `dataSources` arrays. Both keys are iterated rather than short-circuited on
/// the first present one: `Option::or_else` only falls through on `None`, so a
/// body that pairs an empty/`null` `data_sources` with a populated `dataSources`
/// (or vice versa) would otherwise slip the second array past the scan. Mirrors
/// the dual-casing extraction in the sibling `ai_request_guard` plugin.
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
/// camelCase value from the scan.
fn azure_role_information_values(source: &Value) -> impl Iterator<Item = &str> {
    let parameters = source.get("parameters");
    ["role_information", "roleInformation"]
        .into_iter()
        .filter_map(move |key| parameters.and_then(|p| p.get(key)).and_then(Value::as_str))
}

/// Collect Azure OpenAI "On Your Data" per-data-source instruction text for
/// Content-mode scanning. The backend applies
/// `data_sources[].parameters.role_information` (and the camelCase
/// `dataSources[].parameters.roleInformation`) as a de-facto system prompt even
/// when the top-level `messages` carry only ordinary `user` turns, so PII or a
/// jailbreak smuggled there would otherwise pass Content mode unseen
/// (`ScanMode::All` already covers it via full-body recursion).
///
/// Not gated by `exclude_roles`: that set filters chat *message roles* (the
/// `role` field on a message/part), but `role_information` is a nested config
/// field with no `role` to match against — and it is exactly where a payload
/// would be hidden — so it is always scanned.
fn collect_azure_role_information_text<'a>(json: &'a Value, texts: &mut Vec<&'a str>) {
    for source in azure_data_source_items(json) {
        for role_information in azure_role_information_values(source) {
            texts.push(role_information);
        }
    }
}

/// Redact PII in every Azure "On Your Data" `role_information` instruction
/// (both `data_sources`/`dataSources` outer casings and
/// `role_information`/`roleInformation` inner casings), mirroring
/// `collect_azure_role_information_text` so Content-mode detection and redaction
/// stay symmetric. Without this, `Redact` mode would report the PII removed
/// while forwarding the original `role_information` unchanged (a fail-open
/// bypass). Both casings are iterated (no short-circuit) for the same reason the
/// scan helpers iterate both.
fn redact_azure_role_information(json: &mut Value, redact: &impl Fn(&str) -> String) {
    for outer_key in ["data_sources", "dataSources"] {
        let Some(sources) = json.get_mut(outer_key).and_then(Value::as_array_mut) else {
            continue;
        };
        for source in sources.iter_mut() {
            let Some(parameters) = source.get_mut("parameters").and_then(Value::as_object_mut)
            else {
                continue;
            };
            for inner_key in ["role_information", "roleInformation"] {
                if let Some(text) = parameters.get(inner_key).and_then(Value::as_str) {
                    let redacted = redact(text);
                    if redacted != text {
                        parameters.insert(inner_key.to_string(), Value::String(redacted));
                    }
                }
            }
        }
    }
}

/// Whether a Cohere `chat_history[].role` is excluded by `exclude_roles`.
///
/// Cohere spells its roles in upper case (`USER`, `CHATBOT`, `SYSTEM`,
/// `TOOL`) while `exclude_roles` is configured in the OpenAI lower-case
/// spelling, so an exact `HashSet` hit alone would silently ignore the
/// operator's filter on every Cohere body. The fallback compares
/// case-insensitively without allocating per turn; `exclude_roles` is an
/// operator-sized set (usually empty or one entry), so the linear scan is not
/// a hot-path cost.
fn cohere_role_excluded(role: Option<&str>, exclude_roles: &HashSet<String>) -> bool {
    let Some(role) = role else {
        return false;
    };
    if exclude_roles.contains(role) {
        return true;
    }
    let matches_role = |excluded: &str| excluded.eq_ignore_ascii_case(role);
    exclude_roles.iter().map(String::as_str).any(matches_role)
}

/// Collect Cohere v1 `/chat` history text for Content-mode scanning:
/// `chat_history[].message`, the prior turns of the conversation. The current
/// turn (`message`) and the system prompt (`preamble`) are ordinary
/// [`CONTENT_SCAN_FIELDS`] entries; the history is an array of
/// `{role, message}` objects that no top-level field reaches, so without this
/// every turn but the last passed Content mode unscanned.
///
/// Each turn's `role` is filtered through [`cohere_role_excluded`] exactly as
/// `messages[].role` is filtered, and the message value accepts the same
/// string / array-of-strings / content-part shapes as any other prompt field.
fn collect_cohere_chat_history_text<'a>(
    json: &'a Value,
    exclude_roles: &HashSet<String>,
    texts: &mut Vec<&'a str>,
) {
    let Some(history) = json.get("chat_history").and_then(Value::as_array) else {
        return;
    };
    for turn in history {
        if cohere_role_excluded(turn.get("role").and_then(Value::as_str), exclude_roles) {
            continue;
        }
        if let Some(message) = turn.get("message") {
            collect_field_text(message, exclude_roles, texts);
        }
    }
}

/// Redact every Cohere history turn scanned by
/// [`collect_cohere_chat_history_text`], keeping Content-mode detection and
/// redaction symmetric.
fn redact_cohere_chat_history_text(
    json: &mut Value,
    exclude_roles: &HashSet<String>,
    redact: &impl Fn(&str) -> String,
) {
    let Some(history) = json.get_mut("chat_history").and_then(Value::as_array_mut) else {
        return;
    };
    for turn in history.iter_mut() {
        if cohere_role_excluded(turn.get("role").and_then(Value::as_str), exclude_roles) {
            continue;
        }
        if let Some(message) = turn.get_mut("message") {
            redact_field_text(message, exclude_roles, redact);
        }
    }
}

/// Cohere document-map member holding the citation identifier. It is
/// bookkeeping for citation retrieval rather than prompt prose, so it is not
/// scanned or rewritten.
const DOCUMENT_ID_MEMBER: &str = "id";

/// Cohere document-map member naming the document members the provider keeps
/// out of the model-visible rendering. Neither the control list nor the members
/// it names reach the model, so neither is scanned or rewritten.
const DOCUMENT_EXCLUDES_MEMBER: &str = "_excludes";

/// Parse a document's exclusion control once before visiting its members. This
/// keeps processing linear when both collections are attacker-controlled.
fn document_excluded_members(excludes: Option<&Value>) -> HashSet<&str> {
    match excludes {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        // Tolerate the single-value spelling of the same control.
        Some(Value::String(excluded)) => HashSet::from([excluded.as_str()]),
        _ => HashSet::new(),
    }
}

/// Whether a Cohere document-map member is bookkeeping the provider keeps out
/// of what the model reads: the citation [`DOCUMENT_ID_MEMBER`], the
/// [`DOCUMENT_EXCLUDES_MEMBER`] control itself, or a member that control names.
fn document_member_is_hidden(member: &str, excluded_members: &HashSet<&str>) -> bool {
    if member == DOCUMENT_ID_MEMBER || member == DOCUMENT_EXCLUDES_MEMBER {
        return true;
    }
    excluded_members.contains(member)
}

/// Collect Cohere v1 `/chat` RAG document text for Content-mode scanning:
/// every eligible member of each top-level `documents[]` entry.
///
/// A Cohere v1 document is an arbitrary string-to-string map and the provider
/// serializes its eligible members into the prompt the model reads, so a
/// reader that stops at a recognized `text` member leaves `title`, `snippet`,
/// `url`, and every operator-chosen key unscanned while the model still sees
/// them — and contributes nothing at all for a document with no recognized
/// member. Documents are therefore read member-wise, minus the members
/// [`document_member_is_hidden`] excludes. Member *names* are not scanned:
/// they are structure rather than operator-supplied prose, and the redactor
/// cannot rewrite a key without changing the document the provider receives.
///
/// Mirrors the member-wise reading the sibling `ai_request_guard` counts, so a
/// shape one plugin reads is not silently invisible to the other (issue
/// #4792).
///
/// An entry that carries a `type` discriminator is a content *part*, not a
/// document map, so it keeps the ordinary [`text_content_part_text`] gate and
/// non-text multimodal parts stay out. A bare-string entry contributes itself.
/// Each retained member value is read through the same bounded one-level
/// traversal a tool-result payload gets ([`collect_tool_result_content_text`]),
/// so a document that nests content parts is still read and nothing recurses.
fn collect_cohere_document_text<'a>(json: &'a Value, texts: &mut Vec<&'a str>) {
    let Some(documents) = json.get("documents").and_then(Value::as_array) else {
        return;
    };
    for document in documents {
        let Some(object) = document.as_object() else {
            collect_tool_result_content_text(Some(document), texts);
            continue;
        };
        if object.contains_key("type") {
            if let Some(text) = text_content_part_text(document) {
                texts.push(text);
            }
            continue;
        }
        let excluded_members = document_excluded_members(object.get(DOCUMENT_EXCLUDES_MEMBER));
        for (member, value) in object {
            if document_member_is_hidden(member, &excluded_members) {
                continue;
            }
            collect_tool_result_content_text(Some(value), texts);
        }
    }
}

/// Redact every Cohere document member scanned by
/// [`collect_cohere_document_text`], keeping Content-mode detection and
/// redaction symmetric.
///
/// The `_excludes` control is cloned before the map is borrowed mutably, and
/// only for a document that actually carries one, so the redactor applies the
/// same [`document_member_is_hidden`] predicate the detector did.
fn redact_cohere_document_text(json: &mut Value, redact: &impl Fn(&str) -> String) {
    let Some(documents) = json.get_mut("documents").and_then(Value::as_array_mut) else {
        return;
    };
    for document in documents.iter_mut() {
        if !document.is_object() {
            redact_tool_result_content_text(Some(document), redact);
            continue;
        }
        if document.get("type").is_some() {
            redact_content_part_text(document, redact);
            continue;
        }
        let excludes = document.get(DOCUMENT_EXCLUDES_MEMBER).cloned();
        let excluded_members = document_excluded_members(excludes.as_ref());
        let Some(object) = document.as_object_mut() else {
            continue;
        };
        for (member, value) in object.iter_mut() {
            if document_member_is_hidden(member, &excluded_members) {
                continue;
            }
            redact_tool_result_content_text(Some(value), redact);
        }
    }
}

/// Collect Google Vertex legacy `predict` prompt text for Content-mode
/// scanning: `instances[].prompt`. These bodies carry no `messages` array and
/// none of the [`CONTENT_SCAN_FIELDS`], so the whole prompt passed Content
/// mode unscanned (`ScanMode::All` already covered it via full-body
/// recursion).
///
/// Scoped to each instance's `prompt` rather than the whole instance object:
/// the surrounding instance fields are prediction inputs and identifiers, not
/// model-visible prose, which matches how the sibling `ai_semantic_firewall`
/// reads `$.instances[*].prompt`.
fn collect_vertex_instance_prompts<'a>(
    json: &'a Value,
    exclude_roles: &HashSet<String>,
    texts: &mut Vec<&'a str>,
) {
    let Some(instances) = json.get("instances").and_then(Value::as_array) else {
        return;
    };
    for instance in instances {
        if let Some(prompt) = instance.get("prompt") {
            collect_field_text(prompt, exclude_roles, texts);
        }
    }
}

/// Redact every Vertex instance prompt scanned by
/// [`collect_vertex_instance_prompts`], keeping Content-mode detection and
/// redaction symmetric.
fn redact_vertex_instance_prompts(
    json: &mut Value,
    exclude_roles: &HashSet<String>,
    redact: &impl Fn(&str) -> String,
) {
    let Some(instances) = json.get_mut("instances").and_then(Value::as_array_mut) else {
        return;
    };
    for instance in instances.iter_mut() {
        if let Some(prompt) = instance.get_mut("prompt") {
            redact_field_text(prompt, exclude_roles, redact);
        }
    }
}

/// Recursively redact PII in all string values within a JSON Value.
///
/// `STRUCTURAL_KEYS` (model name, IDs, roles, request parameters) exists to
/// protect *top-level* request fields whose scalar values may incidentally
/// match a PII regex (e.g. a `model` name or an `id`) from being corrupted.
/// That protection is applied ONLY to a scalar string held directly by a
/// structural key at the top level of the body. Below the top level, those
/// same key names are attacker-controllable hiding spots, so PII nested under
/// them — e.g. `{"metadata":{"type":"<PII>"}}` or `{"id":{"note":"<PII>"}}` —
/// is still redacted. The walker also always recurses into nested objects and
/// arrays even under a top-level structural key, so PII cannot be hidden by
/// wrapping it in a container. Without this, redaction was fail-open: PII was
/// reported as detected but forwarded to the provider unredacted purely
/// because of attacker-controlled JSON structure.
///
/// `top_level` is true only for the root object's direct fields.
fn redact_json_strings(
    value: &mut Value,
    patterns: &[PiiPattern],
    top_level: bool,
    budget: &RedactionBudget,
) {
    if budget.is_exhausted() {
        return;
    }
    match value {
        Value::String(s) => {
            let result = redact_text_bounded(s.as_str(), patterns, budget);
            if result != *s {
                *s = result;
            }
        }
        // Numeric scalar PII (e.g. a bare `{"ssn":123456789}` or a numeric
        // credit-card number). `ScanMode::All` detection collects stringified
        // numbers, so a number that matches a PII pattern must actually be
        // removed here — otherwise it is forwarded unchanged while the request
        // is reported as redacted. A number has no in-place string to rewrite,
        // so when it matches we replace the whole scalar with the placeholder
        // string. The type change (number -> string) is the safe direction for
        // a privacy control: the alternative is leaking the value. Only the
        // first matching pattern's placeholder is used; a number matches at
        // most one PII shape in practice. The top-level structural carve-out
        // below prevents legitimate top-level numerics (timestamps, token
        // limits) from being rewritten.
        Value::Number(n) => {
            let rendered = n.to_string();
            if let Some(pattern) = patterns.iter().find(|p| p.regex.is_match(&rendered)) {
                // Replacing a scalar can grow the document just like rewriting
                // a string, so charge the same aggregate allowance, measured
                // as serialized: the escaped placeholder plus its quotes.
                let growth = super::ai_response_guard::json_escaped_len(&pattern.placeholder)
                    .saturating_add(2)
                    .saturating_sub(rendered.len());
                if growth > 0 && !budget.charge_growth(growth) {
                    return;
                }
                *value = Value::String(pattern.placeholder.clone());
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_strings(item, patterns, false, budget);
            }
        }
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                // Preserve only top-level structural scalar values. LLM
                // request parameters are preserved only when they are numeric;
                // string values in fields such as `seed` or `n` are
                // attacker-controlled content and must be redacted. Always
                // recurse into nested objects/arrays, and never skip nested
                // occurrences of these key names, so PII cannot hide under a
                // structural key.
                if top_level && should_preserve_top_level_scalar(k, val) {
                    continue;
                }
                redact_json_strings(val, patterns, false, budget);
            }
        }
        // PII carried in an object KEY name (e.g. `{"a@b.com":"x"}`) cannot be
        // rewritten here without rebuilding the map, and renaming keys risks
        // collisions and reorders the document. Such PII is instead caught by
        // the post-redaction re-scan in `apply_redaction_in_place`, which fails
        // the request closed rather than forwarding key PII while reporting it
        // redacted. Bool / Null carry no PII.
        _ => {}
    }
}
