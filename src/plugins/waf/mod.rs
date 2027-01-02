//! Web Application Firewall (WAF) plugin.
//!
//! Content-pattern threat detection for HTTP-family traffic. The plugin is
//! intentionally scoped to payload and metadata inspection; authentication,
//! authorization, rate limiting, protocol smuggling defense, and structural
//! schema validation remain in their dedicated plugins/core layers.
//!
//! Query scanning uses the raw query string even after the proxy pipeline has
//! materialized the parsed query map, so duplicate raw pairs remain visible for
//! HPP checks instead of being collapsed by `HashMap` parsing. Each `&`/`=`-
//! split component is then run through a bounded canonical percent-decode
//! (including `%2f`) shared by query-value rules and the built-in FullUrl
//! FE-PATHTRAV/LFI signatures that opt into that mirror at compile time; the
//! raw query bytes are never rewritten. Synthetic contexts without a raw query
//! string fall back to the decoded `RequestContext::query_params` map for
//! key/value scans and best-effort full-URL checks.

mod config_values;
mod decode;
mod defaults;
mod exemptions;
mod grpc;
mod json_doc;
mod normalize;
mod offload;
pub(crate) use normalize::html_entity_decode;
mod rules;
mod scan;
mod stream;
mod websocket;
mod xml_text;

use crate::plugins::utils::log_sampling::warn_sampled;

use async_trait::async_trait;
use bytes::Bytes;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use self::config_values::{
    optional_bool, optional_string, optional_string_vec, optional_u8, optional_u16, optional_u64,
    optional_usize, parse_severity,
};
use self::defaults::default_rules;
use self::exemptions::CompiledExemptions;
use self::grpc::DecodeCharge;
use self::offload::ScanFailed;
use self::rules::{
    CompiledRule, CompiledRules, ParanoiaLevels, RuleAction, RuleHit, RuleTarget, Severity,
    WafRule, compile_rules, parse_custom_rule, parse_rule_action, parse_rule_overrides,
};
use self::scan::{
    HttpBody, HttpBodyScan, RuleVerdicts, ScanBudget, ScanEngine, ScanOutcome, ScanSubject,
};
use self::stream::{
    StreamWafConfig, TLS_CLIENT_HELLO_MIN_PREFIX, looks_like_tls_client_hello, parse_stream_config,
};
use super::utils::sse::{is_text_event_stream_media_type, original_response_is_event_stream};
use super::utils::synthetic_response::{
    request_method_omits_response_body, synthetic_response_omits_body,
};
use super::{
    ALL_PROTOCOLS, HTTP_FAMILY_PROTOCOLS, Plugin, PluginResult, ProxyProtocol, RequestContext,
    ResponseTrailerPolicy, StreamBytesKind, StreamConnectionContext, StreamFrontendTransport,
    UdpDatagramContext, UdpDatagramDirection, UdpDatagramVerdict, WafScorePhase,
    WebSocketFrameDirection,
};
use crate::config::types::BackendScheme;
use crate::proxy::response_buffer_budget::{BudgetRef, charged_copy};
use crate::util::unknown_keys::reject_unknown_keys;

/// Exhaustive top-level WAF config keys. Unknown properties are rejected before
/// defaults apply so typos cannot silently weaken enforcement (for example
/// `default_rule_actoin` leaving built-ins monitor-only).
const WAF_CONFIG_KEYS: &[&str] = &[
    "mode",
    "default_rule_action",
    "category_modes",
    "paranoia_level",
    "detection_paranoia_level",
    "request_inspection",
    "request_body_inspection",
    "response_inspection",
    "response_body_inspection",
    "log_to_metadata",
    "log_to_stdout",
    "scan_budget_ms",
    "max_scan_bytes",
    "on_scan_timeout",
    "on_body_too_large",
    "on_unlisted_content_type",
    "on_unlisted_response_content_type",
    "include_default_rules",
    "disabled_default_rules",
    "rule_modes",
    "rule_overrides",
    "custom_rules",
    "scoring",
    "global_exemptions",
    "body_methods",
    "body_content_types",
    "inspect_multipart",
    "inspect_binary_body",
    "disallowed_methods",
    "reject_status_code",
    "reject_content_type",
    "reject_body",
    "stream",
];

const SCORING_CONFIG_KEYS: &[&str] = &["enabled", "block_threshold", "weights"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GlobalMode {
    Enforce,
    Monitor,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimeoutAction {
    /// Forward silently, with no record that the deadline was missed.
    Allow,
    /// Strictest: reject on every over-budget scan, on every governed surface,
    /// independently of global mode and of which rules enforce.
    Block,
    /// Opt-in strict-latency posture. A CLEAN over-budget BODY scan is rejected
    /// when the governed direction carries an enforcing body policy, and logged
    /// and allowed otherwise — the disposition-aware shape and vocabulary
    /// `on_body_too_large: fail_closed` already uses. The scan itself always ran
    /// to completion (issue #5528), so this defends a latency budget rather than
    /// a coverage gap; `monitor` mode and monitor-only rule sets never start
    /// blocking.
    FailClosed,
    /// Default. Forward, but warn and write `waf.scan_timed_out`. Since the scan
    /// always runs and its hits always decide first, an over-budget CLEAN result
    /// is a latency signal rather than lost coverage.
    LogAndAllow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TooLargeAction {
    /// Default. A governed body that does not fit inside `max_scan_bytes` is
    /// rejected when the direction actually carries an enforcing body policy,
    /// and prefix-scanned (with truncation metadata) otherwise. This closes the
    /// deterministic "pad the prefix, hide the payload in the suffix" bypass
    /// (`GHSA-7jh9-fjqf-jcvf`) without making monitor-only policy block.
    FailClosed,
    /// Explicit compatibility opt-out: scan only the first `max_scan_bytes` and
    /// forward the complete body even when an enforcing body rule is
    /// configured. Prefix-only inspection is *not* a complete body control.
    ScanTruncated,
    /// Do not inspect an oversize body at all.
    Skip,
    /// Strictest: reject every oversize governed body while globally enforcing,
    /// even when no body rule is set to enforce.
    Block,
}

/// What happens to a body the WAF will not inspect because its `Content-Type`
/// falls outside the configured scan scope (`body_content_types`,
/// `inspect_multipart`, `inspect_binary_body`). `on_unlisted_content_type`
/// governs request bodies and `on_unlisted_response_content_type` response
/// bodies.
///
/// The declared media type is attacker-controlled, and many backends parse a
/// body without consulting it (Go handlers that `json.Unmarshal` the raw body,
/// Flask `get_json(force=True)`, frameworks with a default body parser). A
/// JSON payload sent as `application/octet-stream`, `text/csv`, or with no
/// `Content-Type` at all therefore reaches such a backend while every body
/// rule is skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnlistedContentTypeAction {
    /// Forward the body uninspected.
    Allow,
    /// Reject a non-empty unlisted body when an enforcing body policy for its
    /// direction applies to this request, so an enforcing rule cannot be
    /// sidestepped by relabelling the payload. Monitor-only policy never
    /// starts blocking. Default in both directions.
    FailClosed,
    /// Strict allowlist: reject every non-empty unlisted body while globally
    /// enforcing.
    Block,
}

/// Which governed body a size decision is being made about. Selects the rule
/// set whose enforcement is at stake so a request-only policy cannot make a
/// response fail closed (and vice versa).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyDirection {
    Request,
    Response,
}

impl BodyDirection {
    /// Fixed-cardinality metadata value. Never derived from body content.
    fn as_metadata_target(self) -> &'static str {
        match self {
            BodyDirection::Request => "request_body",
            BodyDirection::Response => "response_body",
        }
    }
}

#[derive(Debug)]
struct WafConfig {
    mode: GlobalMode,
    paranoia_level: u8,
    /// `>= paranoia_level`. Rules between the two levels are detection-only.
    detection_paranoia_level: u8,
    request_inspection: bool,
    request_body_inspection: bool,
    response_inspection: bool,
    response_body_inspection: bool,
    log_to_metadata: bool,
    log_to_stdout: bool,
    scan_budget_ms: u64,
    max_scan_bytes: usize,
    on_scan_timeout: TimeoutAction,
    on_body_too_large: TooLargeAction,
    on_unlisted_content_type: UnlistedContentTypeAction,
    on_unlisted_response_content_type: UnlistedContentTypeAction,
    body_methods: Vec<String>,
    body_content_types: Vec<String>,
    inspect_multipart: bool,
    inspect_binary_body: bool,
    reject_status_code: u16,
    reject_content_type: String,
    reject_body: String,
    scoring: Option<ScoringConfig>,
}

/// Anomaly-scoring configuration. Present only when scoring is enabled.
#[derive(Debug)]
struct ScoringConfig {
    block_threshold: u32,
    /// Per-severity weight, indexed by `Severity as usize`
    /// (info, low, medium, high, critical).
    weights: [u32; 5],
}

impl ScoringConfig {
    fn weight(&self, severity: Severity) -> u32 {
        self.weights[severity as usize]
    }

    /// Anomaly-score contribution of one matched rule. Detection-only rules
    /// observe a higher paranoia level without participating in the blocking
    /// posture, so they contribute nothing.
    fn contribution(&self, rule: &CompiledRule) -> u32 {
        if rule.detection_only {
            return 0;
        }
        rule.score.unwrap_or_else(|| self.weight(rule.severity))
    }
}

#[derive(Debug)]
struct SpecialRuleIndices {
    encoding: Option<usize>,
    overlong_utf8: Option<usize>,
    hpp: Option<usize>,
    method: Option<usize>,
    method_override: Option<usize>,
}

#[derive(Debug)]
pub struct Waf {
    config: WafConfig,
    engine: Arc<ScanEngine>,
    active: bool,
    /// Optional raw-stream (TCP/UDP) inspection. `None` keeps the plugin
    /// HTTP-only and untouched.
    stream: Option<StreamWafConfig>,
    /// Protocols this instance attaches to. Includes the stream protocols only
    /// when `stream` inspection is configured, so HTTP-only WAFs are unchanged.
    supported_protocols: &'static [ProxyProtocol],
    /// Process-unique runtime id used as the private request-score map key.
    instance_id: u64,
    /// Stable validated plugin-config identity for transaction-log ownership.
    identity: Arc<str>,
    /// Precomputed `waf.instances.<identity>.score` metadata key (cold path).
    score_metadata_key: Arc<str>,
    /// `global_exemptions.header_present` names. Their values are shared
    /// secrets, so diagnostics and policy calls must never see them.
    request_headers_to_redact: Vec<String>,
    /// Budget for a gRPC-Web text body's decode and for the copy of a body that
    /// another thread scans. `None` in production, see
    /// [`Self::grpc_decode_budget`] and [`Self::scan_copy_budget`]. Tests bind an
    /// isolated budget.
    test_body_budget: Option<BudgetRef<'static>>,
}

/// Size the off-worker body scans from the configured blocking pool. Called once
/// at startup, before a listener is bound.
pub fn initialize_scan_slots(blocking_threads: Option<usize>) {
    offload::initialize(blocking_threads);
}

/// Run `future` with its own scan slots. Not a production API: external tests
/// use it to hold every slot, or to close them, which fails a scan.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub async fn with_scan_slots_for_test<F: Future>(
    slots: Arc<tokio::sync::Semaphore>,
    future: F,
) -> F::Output {
    offload::with_test_slots(slots, future).await
}

static NEXT_WAF_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

/// The gateway capacity terminal for a gRPC-Web text body whose decode the
/// budget could not admit under an enforcing body policy: `503` /
/// `RESOURCE_EXHAUSTED`, as `body_validator` answers the same condition.
fn grpc_decode_capacity_refusal(
    ctx: &mut RequestContext,
    direction: BodyDirection,
) -> PluginResult {
    use crate::proxy::response_buffer_budget as budget;
    let (status_code, body, grpc_status, grpc_message) = match direction {
        BodyDirection::Request => (
            budget::REQUEST_DECODE_OVERLOAD_STATUS,
            budget::REQUEST_DECODE_OVERLOAD_BODY,
            budget::REQUEST_DECODE_OVERLOAD_GRPC_STATUS,
            budget::REQUEST_DECODE_OVERLOAD_GRPC_MESSAGE,
        ),
        BodyDirection::Response => (
            budget::RESPONSE_BUFFER_OVERLOAD_STATUS,
            budget::RESPONSE_BUFFER_OVERLOAD_BODY,
            budget::RESPONSE_BUFFER_OVERLOAD_GRPC_STATUS,
            budget::RESPONSE_BUFFER_OVERLOAD_GRPC_MESSAGE,
        ),
    };
    // Typed provenance so the response finalizer publishes this fixed gateway
    // terminal as written instead of re-deciding it.
    ctx.mark_gateway_capacity_response_selected();
    PluginResult::Reject {
        status_code,
        body: body.to_string(),
        headers: HashMap::from([
            ("grpc-status".to_string(), grpc_status.to_string()),
            ("grpc-message".to_string(), grpc_message.to_string()),
        ]),
    }
}

impl Waf {
    fn body_encoding_specials_active(&self) -> bool {
        self.engine.specials.encoding.is_some() || self.engine.specials.overlong_utf8.is_some()
    }

    fn has_enforcing_response_header_policy(&self) -> bool {
        if self.config.mode != GlobalMode::Enforce
            || !self.engine.compiled.response_header_rules_active
        {
            return false;
        }
        let scoring_enabled = self.config.scoring.is_some();
        self.engine.compiled.rules.iter().any(|rule| {
            matches!(&rule.target, self::rules::RuleTarget::ResponseHeaders)
                && !rule.detection_only
                && (scoring_enabled || rule.action == RuleAction::Enforce)
        })
    }

    /// Whether a body in `direction` can actually be blocked by this instance:
    /// globally enforcing, not request-wide exempt, and either anomaly scoring
    /// can consume an applicable body-rule hit or an applicable rule that reads
    /// that body — including the body-scoped encoding specials, which run on
    /// both directions — is itself set to enforce.
    ///
    /// This is the predicate that decides whether an unscannable body is a
    /// protection-mechanism failure or merely a lost observation.
    fn has_enforcing_body_policy(&self, direction: BodyDirection, ctx: &RequestContext) -> bool {
        if self.config.mode != GlobalMode::Enforce
            || self.engine.exemptions.suppresses_rule_for_request(ctx)
        {
            return false;
        }
        let scoring = self.config.scoring.as_ref();
        let encoding = self.engine.specials.encoding;
        let overlong_utf8 = self.engine.specials.overlong_utf8;
        self.engine
            .compiled
            .rules
            .iter()
            .enumerate()
            .any(|(index, rule)| {
                if !rule.matches_conditions(ctx) {
                    return false;
                }
                let reads_body = match direction {
                    BodyDirection::Request => matches!(
                        rule.target,
                        self::rules::RuleTarget::BodyText
                            | self::rules::RuleTarget::BodyJsonPath(_)
                    ),
                    BodyDirection::Response => {
                        matches!(rule.target, self::rules::RuleTarget::ResponseBody)
                    }
                };
                let reads_direction =
                    reads_body || encoding == Some(index) || overlong_utf8 == Some(index);
                // A rule that neither enforces nor adds to the anomaly score can
                // never refuse this body, so it does not make the body policy
                // enforcing even when scoring is on.
                reads_direction
                    && !rule.detection_only
                    && (rule.action == RuleAction::Enforce
                        || scoring.is_some_and(|scoring| scoring.contribution(rule) > 0))
            })
    }

    fn has_enforcing_response_body_policy(&self, ctx: &RequestContext) -> bool {
        self.has_enforcing_body_policy(BodyDirection::Response, ctx)
    }

    /// Whether an unconditional `block` disposition (`on_body_too_large`,
    /// `on_unlisted_content_type`, `on_unlisted_response_content_type`) can
    /// refuse this request: globally enforcing, and no
    /// `global_exemptions.header_present` secret has suppressed the WAF for it.
    ///
    /// A matched `header_present` secret marks a trusted hop for which every
    /// rule hit and every `fail_closed` decision is already suppressed
    /// (`has_enforcing_body_policy` answers false); the strict `block` values
    /// honor the same exemption so one request is never trusted by one
    /// disposition and refused by its stricter sibling.
    fn strict_block_applies(&self, ctx: &RequestContext) -> bool {
        self.config.mode == GlobalMode::Enforce
            && !self.engine.exemptions.suppresses_rule_for_request(ctx)
    }

    fn handle_unbounded_response_stream(&self, ctx: &mut RequestContext) -> PluginResult {
        if self.config.log_to_metadata {
            ctx.set_waf_metadata("waf.response_stream_uninspectable", "true");
        }
        // An unbounded stream has no prefix at all, so the `scan_truncated`
        // compatibility opt-out (which only concedes the *suffix* of a bounded
        // body) does not reach it: it stays fail-closed exactly as before.
        let should_block = match self.config.on_body_too_large {
            TooLargeAction::Skip => false,
            TooLargeAction::Block => self.strict_block_applies(ctx),
            TooLargeAction::FailClosed | TooLargeAction::ScanTruncated => {
                self.has_enforcing_response_body_policy(ctx)
            }
        };
        if should_block {
            if self.config.log_to_metadata {
                ctx.set_waf_metadata("waf.action", "blocked");
                ctx.set_waf_metadata_if_absent("waf.block_reason", "unbounded_response_stream");
            }
            return self.reject();
        }
        if self.config.log_to_metadata {
            ctx.set_waf_metadata("waf.action", "stream_uninspected");
        }
        PluginResult::Continue
    }

    // Kept for direct construction by the external integration-test suites;
    // the production plugin cache always supplies the stable config id below.
    pub fn new(config: &Value) -> Result<Self, String> {
        Self::new_with_config_id(config, None)
    }

    /// Credential header metadata for candidate admission without compiling
    /// WAF rule packs. Use the runtime exemption parser to keep names aligned.
    pub(crate) fn credential_headers_for_composition(
        config: &Value,
    ) -> Result<Vec<String>, String> {
        let object = config
            .as_object()
            .ok_or_else(|| "waf: config must be an object".to_string())?;
        CompiledExemptions::from_config(object.get("global_exemptions"))
            .map(|exemptions| exemptions.header_present_names())
    }

    /// Construct a WAF instance with an optional stable plugin-config resource id.
    ///
    /// Production `PluginCache` passes `Some(&pc.id)` so request-private anomaly
    /// scores and transaction metadata are owned by that configured instance.
    /// Direct/test construction may pass `None` and receives a process-unique
    /// `standalone-<n>` identity so sibling `Waf::new` calls never share an
    /// accumulator.
    pub fn new_with_config_id(config: &Value, config_id: Option<&str>) -> Result<Self, String> {
        let object = config
            .as_object()
            .ok_or_else(|| "waf: config must be an object".to_string())?;

        // Reject unknown keys before any defaults so a typo cannot admit a
        // weaker policy while construction reports success.
        reject_unknown_keys(object, "config", WAF_CONFIG_KEYS, "waf: `config`: ")?;

        let mode = parse_global_mode(
            optional_string(object, "mode")?
                .as_deref()
                .unwrap_or("enforce"),
        )?;
        let paranoia_level = optional_u8(object, "paranoia_level")?.unwrap_or(1);
        if !(1..=4).contains(&paranoia_level) {
            return Err("waf: `paranoia_level` must be from 1 to 4".to_string());
        }
        // Detection-only paranoia band (CRS `detection_paranoia_level`): rules
        // above `paranoia_level` but within this level are compiled and
        // reported, never blocking or scoring. Defaults to the blocking level,
        // i.e. no band.
        let detection_paranoia_level =
            optional_u8(object, "detection_paranoia_level")?.unwrap_or(paranoia_level);
        if !(1..=4).contains(&detection_paranoia_level) {
            return Err("waf: `detection_paranoia_level` must be from 1 to 4".to_string());
        }
        if detection_paranoia_level < paranoia_level {
            return Err(
                "waf: `detection_paranoia_level` must be greater than or equal to `paranoia_level`"
                    .to_string(),
            );
        }

        let request_inspection = optional_bool(object, "request_inspection")?.unwrap_or(true);
        let request_body_inspection =
            optional_bool(object, "request_body_inspection")?.unwrap_or(true);
        let response_inspection = optional_bool(object, "response_inspection")?.unwrap_or(false);
        let response_body_inspection =
            optional_bool(object, "response_body_inspection")?.unwrap_or(false);
        let log_to_metadata = optional_bool(object, "log_to_metadata")?.unwrap_or(true);
        let log_to_stdout = optional_bool(object, "log_to_stdout")?.unwrap_or(false);
        let scan_budget_ms = optional_u64(object, "scan_budget_ms")?.unwrap_or(50);
        let max_scan_bytes = optional_usize(object, "max_scan_bytes")?.unwrap_or(1_048_576);
        if max_scan_bytes == 0 {
            return Err("waf: `max_scan_bytes` must be greater than zero".to_string());
        }
        // The budget is post-hoc only (issue #5528): a scan that missed its
        // deadline still ran to completion and its hits still rejected, so a
        // clean over-budget result is a latency signal and the default records
        // it rather than refusing traffic the WAF fully inspected and cleared.
        // `fail_closed` is the opt-in strict-latency posture, `block` the
        // unconditional one.
        let on_scan_timeout = parse_timeout_action(
            optional_string(object, "on_scan_timeout")?
                .as_deref()
                .unwrap_or("log_and_allow"),
        )?;
        // Fail closed by default (GHSA-7jh9-fjqf-jcvf). `scan_truncated` remains
        // available as an explicit, documented prefix-only opt-out.
        let on_body_too_large = parse_too_large_action(
            optional_string(object, "on_body_too_large")?
                .as_deref()
                .unwrap_or("fail_closed"),
        )?;
        // The request Content-Type is client-chosen, so relabelling a payload
        // must not sidestep an enforcing body rule: fail closed by default.
        // `fail_closed` never refuses unless an enforcing request-body policy
        // applies, so monitor-only deployments are unaffected.
        let on_unlisted_content_type = parse_unlisted_content_type_action(
            "on_unlisted_content_type",
            optional_string(object, "on_unlisted_content_type")?
                .as_deref()
                .unwrap_or("fail_closed"),
        )?;
        // Responses fail closed the same way: the origin choosing an unlisted
        // type (or none) must not let a disclosure stream past an enforcing
        // response-body rule. Routes that serve opaque media under such rules
        // list or exempt it, or set `allow` explicitly.
        let on_unlisted_response_content_type = parse_unlisted_content_type_action(
            "on_unlisted_response_content_type",
            optional_string(object, "on_unlisted_response_content_type")?
                .as_deref()
                .unwrap_or("fail_closed"),
        )?;
        let include_default_rules = optional_bool(object, "include_default_rules")?.unwrap_or(true);
        let disabled_default_rules = optional_string_vec(object, "disabled_default_rules")?
            .unwrap_or_default()
            .into_iter()
            .collect::<HashSet<_>>();
        let rule_modes = parse_rule_modes(object.get("rule_modes"))?;
        // Bulk action for built-in rules. Unset preserves the safe monitor-only
        // default. Compile-time resolution in `compile_rules` skips bulk Enforce
        // for OptInEnforce pack metadata (encoding heuristics); explicit
        // `rule_modes` / `rule_overrides.action` still promote those rules.
        let default_rule_action = optional_string(object, "default_rule_action")?
            .map(|raw| parse_rule_action(&raw, "default_rule_action"))
            .transpose()?;
        let category_modes = parse_category_modes(object.get("category_modes"))?;
        let rule_overrides = parse_rule_overrides(object.get("rule_overrides"))?;
        let default_action = match mode {
            GlobalMode::Enforce => RuleAction::Enforce,
            GlobalMode::Monitor | GlobalMode::Disabled => RuleAction::Monitor,
        };
        let custom_rules = parse_custom_rules(object.get("custom_rules"), default_action)?;
        let exemptions = CompiledExemptions::from_config(object.get("global_exemptions"))?;

        // Parse optional raw-stream (TCP/UDP) inspection up front so a
        // stream-only WAF (no HTTP rule pack) is still a valid configuration.
        let stream = parse_stream_config(object)?;

        let mut all_rules: Vec<(WafRule, bool)> = Vec::new();
        if include_default_rules {
            all_rules.extend(default_rules().into_iter().map(|rule| (rule, true)));
        }
        all_rules.extend(custom_rules.into_iter().map(|rule| (rule, false)));
        if all_rules.is_empty() && stream.is_none() {
            return Err(
                "waf: no rules configured — enable default rules, provide custom_rules, or configure stream inspection"
                    .to_string(),
            );
        }
        let compiled = compile_rules(
            all_rules,
            &disabled_default_rules,
            &rule_modes,
            default_rule_action,
            &category_modes,
            &rule_overrides,
            ParanoiaLevels {
                blocking: paranoia_level,
                detection: detection_paranoia_level,
            },
        )?;
        if compiled.is_empty() && stream.is_none() && mode != GlobalMode::Disabled {
            return Err(
                "waf: all configured rules are disabled or above paranoia_level".to_string(),
            );
        }

        let scoring = parse_scoring(object.get("scoring"))?;
        let inspect_multipart = optional_bool(object, "inspect_multipart")?.unwrap_or(false);
        let inspect_binary_body = optional_bool(object, "inspect_binary_body")?.unwrap_or(false);
        let body_methods: Vec<String> = optional_string_vec(object, "body_methods")?
            .unwrap_or_else(default_body_methods)
            .into_iter()
            .map(|method| method.to_ascii_uppercase())
            .collect();
        validate_enforce_mode_has_enforcing_rules(
            mode,
            &compiled,
            stream.as_ref(),
            scoring.as_ref(),
            WafInspectionSurfaces {
                request: request_inspection,
                request_body: request_body_inspection,
                response: response_inspection,
                response_body: response_body_inspection,
                every_request_body_content_type: inspect_multipart && inspect_binary_body,
            },
            on_body_too_large,
            on_unlisted_content_type,
        )?;

        let config = WafConfig {
            mode,
            paranoia_level,
            detection_paranoia_level,
            request_inspection,
            request_body_inspection,
            response_inspection,
            response_body_inspection,
            log_to_metadata,
            log_to_stdout,
            scan_budget_ms,
            max_scan_bytes,
            on_scan_timeout,
            on_body_too_large,
            on_unlisted_content_type,
            on_unlisted_response_content_type,
            body_methods,
            body_content_types: optional_string_vec(object, "body_content_types")?
                .unwrap_or_else(default_body_content_types)
                .into_iter()
                .map(|content_type| content_type.to_ascii_lowercase())
                .collect(),
            inspect_multipart,
            inspect_binary_body,
            reject_status_code: optional_u16(object, "reject_status_code")?.unwrap_or(403),
            reject_content_type: optional_string(object, "reject_content_type")?
                .unwrap_or_else(|| "application/json".to_string()),
            reject_body: optional_string(object, "reject_body")?
                .unwrap_or_else(|| r#"{"error":"Forbidden"}"#.to_string()),
            scoring,
        };
        if !(400..=599).contains(&config.reject_status_code) {
            return Err("waf: `reject_status_code` must be from 400 to 599".to_string());
        }

        let specials = SpecialRuleIndices {
            encoding: compiled.find_rule_index("FE-ENCODING-001"),
            overlong_utf8: compiled.find_rule_index("FE-ENCODING-002"),
            hpp: compiled.find_rule_index("FE-HPP-001"),
            method: compiled.find_rule_index("FE-METHOD-001"),
            method_override: compiled.find_rule_index("FE-HEADER-002"),
        };
        // A stream-only WAF (no HTTP rule pack, but stream signatures or the
        // TLS-shape guard) is still active for its stream proxies.
        let active =
            config.mode != GlobalMode::Disabled && (!compiled.is_empty() || stream.is_some());
        let supported_protocols = if active && stream.is_some() {
            ALL_PROTOCOLS
        } else {
            HTTP_FAMILY_PROTOCOLS
        };
        // `instance_id` is a private per-request map key, never an operator-facing
        // identity. Configured construction still mints a unique runtime key so
        // duplicate-id accidents cannot merge sibling accumulators, while the
        // published metadata identity below is the stable plugin-config id.
        let instance_id = NEXT_WAF_INSTANCE_ID.fetch_add(1, Ordering::Relaxed);
        let identity: Arc<str> = match config_id {
            Some(id) => {
                crate::config::types::validate_resource_id(id)
                    .map_err(|error| format!("waf: invalid plugin config id: {error}"))?;
                Arc::from(id)
            }
            None => Arc::from(format!("standalone-{instance_id}")),
        };
        let score_metadata_key: Arc<str> = Arc::from(format!("waf.instances.{identity}.score"));
        let request_headers_to_redact = exemptions.header_present_names();
        Ok(Self {
            config,
            engine: Arc::new(ScanEngine {
                compiled,
                exemptions,
                specials,
                disallowed_methods: optional_string_vec(object, "disallowed_methods")?
                    .unwrap_or_default()
                    .into_iter()
                    .map(|method| method.to_ascii_uppercase())
                    .collect(),
            }),
            active,
            stream,
            supported_protocols,
            instance_id,
            identity,
            score_metadata_key,
            request_headers_to_redact,
            test_body_budget: None,
        })
    }

    /// Charge this instance's gRPC-Web text decodes, in both directions, to
    /// `budget`. Test-only binding.
    #[doc(hidden)]
    pub(crate) fn bind_body_budget_for_test(&mut self, budget: BudgetRef<'static>) {
        self.test_body_budget = Some(budget);
    }

    fn grpc_decode_budget(&self, direction: BodyDirection) -> BudgetRef<'static> {
        self.test_body_budget.unwrap_or(match direction {
            BodyDirection::Request => BudgetRef::request_decode(),
            BodyDirection::Response => BudgetRef::global(),
        })
    }

    /// The copy of a body counts against the budget of the body itself.
    fn scan_copy_budget(&self, direction: BodyDirection) -> BudgetRef<'static> {
        self.test_body_budget.unwrap_or(match direction {
            BodyDirection::Request => BudgetRef::request_buffer(),
            BodyDirection::Response => BudgetRef::global(),
        })
    }

    fn request_is_exempt(&self, ctx: &RequestContext) -> bool {
        self.engine.exemptions.request_short_circuits(ctx)
    }

    /// Whether a body carrying this `Content-Type` is inside the configured
    /// inspection allowlist.
    ///
    /// The rule, in order:
    ///
    /// 1. Exact match of the lowercased base media type (parameters stripped)
    ///    against `body_content_types`.
    /// 2. A `multipart/` prefix defers to `inspect_multipart`.
    /// 3. An RFC 6839 structured-syntax suffix maps onto its base family and
    ///    retries the allowlist: `+json` retries `application/json`, and `+xml`
    ///    retries `application/xml` and `text/xml` (either configured entry
    ///    means "XML" to an operator). Any other suffix falls through.
    /// 4. Otherwise `inspect_binary_body` decides.
    ///
    /// The suffix rule REUSES the operator's configured allowlist rather than
    /// adding hidden types: removing `application/json` from
    /// `body_content_types` still excludes `application/vnd.api+json`, and a
    /// plugin allowing only `text/plain` inspects neither. This is matching
    /// precision inside the existing gate model, not a widening of it — the
    /// suffixed types are the same JSON/XML categories the gate already admits,
    /// and mainstream backends (Spring's `MappingJackson2HttpMessageConverter`,
    /// ASP.NET Core's `SystemTextJsonInputFormatter`) parse `application/*+json`
    /// as JSON, so an exact-match gate lets one header token defeat every
    /// `BodyText` rule.
    ///
    /// Allocation-free beyond the single `to_ascii_lowercase()` the exact match
    /// already needs; this runs on the request path.
    fn should_inspect_body_content_type(&self, content_type: Option<&str>) -> bool {
        let Some(content_type) = content_type else {
            return self.config.inspect_binary_body;
        };
        let base = content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if base.starts_with("multipart/") {
            return self.config.inspect_multipart;
        }
        if self.content_type_allowed(base.as_str()) {
            return true;
        }
        if let Some((_, suffix)) = base.rsplit_once('+') {
            let family_allowed = match suffix {
                "json" => self.content_type_allowed("application/json"),
                "xml" => {
                    self.content_type_allowed("application/xml")
                        || self.content_type_allowed("text/xml")
                }
                _ => false,
            };
            if family_allowed {
                return true;
            }
        }
        self.config.inspect_binary_body
    }

    /// Exact membership of an already-lowercased base media type in the
    /// configured `body_content_types` allowlist.
    fn content_type_allowed(&self, base: &str) -> bool {
        self.config
            .body_content_types
            .iter()
            .any(|allowed| allowed == base)
    }

    fn request_body_eligible_for_scan(&self, content_type: Option<&str>) -> bool {
        self.should_inspect_body_content_type(content_type)
    }

    fn request_method_is_body_method(&self, ctx: &RequestContext) -> bool {
        self.config
            .body_methods
            .iter()
            .any(|method| method.eq_ignore_ascii_case(&ctx.method))
    }

    /// Whether this request may carry a body the request-body policy governs,
    /// decided BEFORE the body is read (buffering and the metadata-only
    /// observation).
    ///
    /// Body governance is not a method allowlist: a backend that parses a body
    /// regardless of method (a servlet reading `getInputStream()` on `GET`, a
    /// search API taking `GET` with a JSON body, WebDAV `SEARCH` / `PROPFIND`)
    /// would otherwise receive a payload that an enforcing body rule refuses
    /// on `POST`, by method choice alone. And an omitted `Content-Length` /
    /// `Content-Type` is not proof of an empty body: HTTP/2 and HTTP/3 carry
    /// DATA without either. So a request is governed when its method is in
    /// `body_methods`, when it carries a `Content-Type`, or when the TRANSPORT
    /// could not prove that it ends with its head
    /// (`RequestContext::inbound_request_body_may_follow`: an HTTP/2 stream
    /// left open after HEADERS, every HTTP/3 request, declared HTTP/1.1
    /// framing). Only a context with no transport evidence (synthetic or test
    /// contexts) falls back to the declared `Content-Length` /
    /// `Transfer-Encoding` framing.
    ///
    /// `CONNECT` is never governed this way: its "body" is a tunnel, not a
    /// request representation, and buffering it would stall the tunnel.
    ///
    /// Every test here is an O(1) field or map lookup on the request path; the
    /// raw-header framing walk runs only for evidence-free contexts.
    fn request_may_carry_governed_body(&self, ctx: &RequestContext) -> bool {
        if self.request_method_is_body_method(ctx) {
            return true;
        }
        if ctx.method.eq_ignore_ascii_case("CONNECT") {
            return false;
        }
        if ctx.headers.contains_key("content-type") {
            return true;
        }
        match ctx.inbound_request_body_may_follow {
            Some(may_follow) => may_follow,
            None => crate::proxy::inbound_request_declares_body(ctx),
        }
    }

    /// The same question once the finalized body is in hand: any non-empty
    /// body is governed whatever the method, and a `body_methods` request is
    /// governed even when empty (preserving its long-standing empty-body
    /// scan).
    fn request_body_is_governed(&self, ctx: &RequestContext, body: &[u8]) -> bool {
        !body.is_empty() || self.request_method_is_body_method(ctx)
    }

    /// Whether `on_unlisted_content_type` governs this request at all: it is
    /// configured, this instance inspects request bodies, and the request is
    /// not exempt. Whether the request carries a governed body, and the
    /// content-type test itself, are left to the caller, which knows whether
    /// it holds the inbound or the finalized header map and body.
    fn unlisted_content_type_policy_applies(&self, ctx: &RequestContext) -> bool {
        self.config.on_unlisted_content_type != UnlistedContentTypeAction::Allow
            && self.requires_request_body_buffering()
            && !self.engine.exemptions.request_short_circuits(ctx)
    }

    /// Whether a non-empty unlisted body would be REFUSED on this request, as
    /// opposed to merely observed. `fail_closed` asks the same question
    /// `on_body_too_large: fail_closed` asks: could an enforcing request-body
    /// policy have refused this body had it been inspectable?
    fn unlisted_content_type_refuses(&self, ctx: &RequestContext) -> bool {
        match self.config.on_unlisted_content_type {
            UnlistedContentTypeAction::Allow => false,
            UnlistedContentTypeAction::Block => self.strict_block_applies(ctx),
            UnlistedContentTypeAction::FailClosed => {
                self.has_enforcing_body_policy(BodyDirection::Request, ctx)
            }
        }
    }

    /// Best-effort, metadata-only record that a body declared by the request's
    /// framing will not be inspected because of its `Content-Type`, for
    /// configurations that observe rather than refuse (`mode: monitor`, or
    /// `fail_closed` with no enforcing body rule applicable here). Refusing
    /// configurations decide exactly, over the finalized body, in
    /// [`Self::decide_unlisted_content_type`]; this path never buffers, so an
    /// HTTP/2 or HTTP/3 body sent without `Content-Length` is not observed.
    ///
    /// Cheapest tests first: an ordinary request with a scanned `Content-Type`
    /// returns before the exemption walk and before `fail_closed` scans every
    /// compiled rule for an applicable enforcing body policy. `block` while
    /// enforcing refuses unless a `header_present` secret suppressed the WAF,
    /// so it records here only for such a trusted request. A declared body is
    /// governed on every method (`request_may_carry_governed_body`), so no
    /// method test is needed.
    fn observe_unlisted_content_type(&self, ctx: &mut RequestContext) {
        if !self.config.log_to_metadata
            || self.config.on_unlisted_content_type == UnlistedContentTypeAction::Allow
            || (self.config.on_unlisted_content_type == UnlistedContentTypeAction::Block
                && self.strict_block_applies(ctx))
            || self
                .request_body_eligible_for_scan(ctx.headers.get("content-type").map(String::as_str))
            || !crate::proxy::inbound_request_declares_body(ctx)
            || !self.unlisted_content_type_policy_applies(ctx)
            || self.unlisted_content_type_refuses(ctx)
        {
            return;
        }
        ctx.set_waf_metadata("waf.body_uninspected", "content_type");
        ctx.set_waf_metadata(
            "waf.body_uninspected_target",
            BodyDirection::Request.as_metadata_target(),
        );
    }

    /// Whether a non-empty response body outside the scan scope would be
    /// REFUSED on this request under `on_unlisted_response_content_type` —
    /// the response-side mirror of [`Self::unlisted_content_type_refuses`].
    /// Callers have already established that response-body buffering applies
    /// (inspection on, an active response-body rule, request not exempt).
    fn unlisted_response_content_type_refuses(&self, ctx: &RequestContext) -> bool {
        match self.config.on_unlisted_response_content_type {
            UnlistedContentTypeAction::Allow => false,
            UnlistedContentTypeAction::Block => self.strict_block_applies(ctx),
            UnlistedContentTypeAction::FailClosed => self.has_enforcing_response_body_policy(ctx),
        }
    }

    /// The `on_unlisted_response_content_type` decision over a buffered,
    /// client-visible response body this instance does not scan. An empty
    /// body carries nothing to inspect and always passes; a body that is not
    /// refused is recorded and forwarded.
    fn decide_unlisted_response_content_type(
        &self,
        ctx: &mut RequestContext,
        body: &[u8],
    ) -> PluginResult {
        if body.is_empty() {
            return PluginResult::Continue;
        }
        let refuses = self.unlisted_response_content_type_refuses(ctx);
        if self.config.log_to_metadata {
            ctx.set_waf_metadata("waf.body_uninspected", "content_type");
            ctx.set_waf_metadata(
                "waf.body_uninspected_target",
                BodyDirection::Response.as_metadata_target(),
            );
            if refuses {
                ctx.set_waf_metadata("waf.action", "blocked");
                ctx.set_waf_metadata_if_absent("waf.block_reason", "content_type");
            }
        }
        if !refuses {
            return PluginResult::Continue;
        }
        if self.config.log_to_stdout {
            warn_sampled!(
                target: "waf",
                proxy = %proxy_id(ctx),
                client_ip = %ctx.client_ip,
                path = %ctx.path,
                method = %ctx.method,
                action = ?self.config.on_unlisted_response_content_type,
                "WAF refused a response body whose Content-Type is outside the inspection scope"
            );
        }
        self.reject()
    }

    /// The exact `on_unlisted_content_type` decision, over the finalized
    /// backend-visible headers and body. Reached only for a request whose body
    /// this instance does not scan; an empty body carries nothing to inspect
    /// and always passes, and a non-empty one is governed on every method.
    fn decide_unlisted_content_type(
        &self,
        ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        if body.is_empty()
            || !self.unlisted_content_type_policy_applies(ctx)
            || self.request_body_eligible_for_scan(headers.get("content-type").map(String::as_str))
        {
            return PluginResult::Continue;
        }
        let refuses = self.unlisted_content_type_refuses(ctx);
        if self.config.log_to_metadata {
            ctx.set_waf_metadata("waf.body_uninspected", "content_type");
            ctx.set_waf_metadata(
                "waf.body_uninspected_target",
                BodyDirection::Request.as_metadata_target(),
            );
            if refuses {
                ctx.set_waf_metadata("waf.action", "blocked");
                ctx.set_waf_metadata_if_absent("waf.block_reason", "content_type");
            }
        }
        if refuses && self.config.log_to_stdout {
            warn_sampled!(
                target: "waf",
                proxy = %proxy_id(ctx),
                client_ip = %ctx.client_ip,
                path = %ctx.path,
                method = %ctx.method,
                action = ?self.config.on_unlisted_content_type,
                "WAF refused a request body whose Content-Type is outside the inspection scope"
            );
        }
        if refuses {
            self.reject()
        } else {
            PluginResult::Continue
        }
    }

    /// Decide a framed gRPC body some of whose messages cannot be inspected
    /// (a compressed message, or more than the per-body message cap).
    ///
    /// Disposition-aware exactly like `on_body_too_large: fail_closed`: when
    /// `direction` carries an enforcing body policy the request or response is
    /// refused, because an enforcing rule cannot be sidestepped by moving the
    /// payload into a `grpc-encoding`-compressed message; otherwise the gap is
    /// recorded and the inspectable messages are still scanned. The WAF never
    /// decodes `grpc-encoding` and never rewrites the frames, so the backend
    /// (or client) receives exactly the wire bytes either way.
    fn decide_uninspectable_grpc_body(
        &self,
        ctx: &mut RequestContext,
        direction: BodyDirection,
        reason: grpc::GrpcUninspectable,
    ) -> Result<(), PluginResult> {
        let refuses = self.has_enforcing_body_policy(direction, ctx);
        let capacity = reason == grpc::GrpcUninspectable::DecodeCapacity;
        if self.config.log_to_metadata {
            ctx.set_waf_metadata("waf.body_uninspected", reason.as_metadata_value());
            ctx.set_waf_metadata(
                "waf.body_uninspected_target",
                direction.as_metadata_target(),
            );
            if refuses && !capacity {
                ctx.set_waf_metadata("waf.action", "blocked");
                ctx.set_waf_metadata_if_absent("waf.block_reason", "grpc_message_uninspectable");
            }
        }
        if !refuses {
            return Ok(());
        }
        if capacity {
            // The bytes may be fine; the gateway had no room to decode them.
            // Refuse with the gateway's capacity terminal, not a WAF block.
            warn_sampled!(
                target: "waf",
                body_target = %direction.as_metadata_target(),
                "WAF refused a gRPC-Web text body: decode budget exhausted"
            );
            return Err(grpc_decode_capacity_refusal(ctx, direction));
        }
        if self.config.log_to_stdout {
            warn_sampled!(
                target: "waf",
                proxy = %proxy_id(ctx),
                client_ip = %ctx.client_ip,
                path = %ctx.path,
                method = %ctx.method,
                body_target = %direction.as_metadata_target(),
                reason = %reason.as_metadata_value(),
                "WAF refused a gRPC body whose messages cannot all be inspected"
            );
        }
        Err(self.reject())
    }

    /// A gRPC-Web text decode the budget refused is decided BEFORE the scan:
    /// an enforcing body policy answers with the capacity terminal, any other
    /// records `grpc_decode_capacity` and passes. Nothing was decoded, so the
    /// scan would only read the undecoded body as unreadable messages, and a
    /// JSON-path rule reporting them would turn gateway memory pressure into a
    /// WAF block (enforcing) or a false hit (observing) on a clean body.
    fn grpc_decode_capacity_terminal(
        &self,
        ctx: &mut RequestContext,
        direction: BodyDirection,
        uninspectable: Option<grpc::GrpcUninspectable>,
    ) -> Option<PluginResult> {
        let reason = uninspectable?;
        if reason != grpc::GrpcUninspectable::DecodeCapacity {
            return None;
        }
        Some(
            match self.decide_uninspectable_grpc_body(ctx, direction, reason) {
                Ok(()) => PluginResult::Continue,
                Err(refusal) => refusal,
            },
        )
    }

    /// Apply the uninspectable-gRPC decision AFTER the scan: hits always
    /// decide first (a matched rule, or a JSON-path rule failing closed on an
    /// unreadable message, keeps its own `waf.block_reason`), and a body the
    /// scan let through is then refused or recorded for the part of it the
    /// WAF could not read.
    fn finish_grpc_body(
        &self,
        ctx: &mut RequestContext,
        direction: BodyDirection,
        uninspectable: Option<grpc::GrpcUninspectable>,
        result: PluginResult,
    ) -> PluginResult {
        if !matches!(result, PluginResult::Continue) {
            return result;
        }
        match uninspectable {
            Some(reason) => match self.decide_uninspectable_grpc_body(ctx, direction, reason) {
                Ok(()) => result,
                Err(refusal) => refusal,
            },
            None => result,
        }
    }

    fn scan_budget(&self) -> ScanBudget {
        ScanBudget::from_millis(self.config.scan_budget_ms)
    }

    /// Scan one HTTP body, on the blocking pool when it is large (see
    /// [`offload`]).
    ///
    /// `shared` is the buffer that `body.bytes` is the start of, if the caller
    /// has it in shared form. Otherwise a scan on another thread needs a copy. It
    /// is made only with a scan slot in hand, so the copies never hold more than
    /// `max_scan_bytes` for each slot, and it is charged to the budget of buffered
    /// bodies until the scan ends. The room for a gRPC-Web text decode is taken
    /// first, because the scan needs it on either thread. If a budget has no room
    /// for one of them, the scan runs in place.
    async fn scan_http_body(
        &self,
        ctx: &RequestContext,
        body: HttpBody<'_>,
        shared: Option<&Bytes>,
    ) -> Result<HttpBodyScan, ScanFailed> {
        let decode_budget = self.grpc_decode_budget(body.direction);
        let scan_budget = self.scan_budget();
        let mut decode = DecodeCharge::new(decode_budget);
        let scan_in_place = |decode| {
            let subject = ScanSubject::Http(ctx);
            self.engine
                .scan_http_body(subject, body, decode, scan_budget)
        };
        if !offload::applies(body.bytes.len()) {
            return Ok(scan_in_place(decode));
        }
        let slot = offload::slot().await?;
        let bytes = if !decode.reserve(body.bytes, body.content_type) {
            None
        } else if let Some(shared) = shared {
            Some(shared.slice_ref(body.bytes))
        } else {
            charged_copy(self.scan_copy_budget(body.direction), body.bytes)
        };
        let Some(bytes) = bytes else {
            // The other requests of this worker get a turn before the long scan,
            // which keeps the slot and the room for the decode like any other.
            tokio::task::yield_now().await;
            return Ok(scan_in_place(decode));
        };
        let engine = Arc::clone(&self.engine);
        let verdicts = RuleVerdicts::of_request(&engine, ctx);
        let content_type = body.content_type.map(str::to_owned);
        let (direction, truncated) = (body.direction, body.truncated);
        offload::run(slot, move || {
            let body = HttpBody {
                direction,
                bytes: &bytes,
                content_type: content_type.as_deref(),
                truncated,
            };
            let subject = ScanSubject::Resolved(&verdicts);
            engine.scan_http_body(subject, body, decode, scan_budget)
        })
        .await
    }

    /// Refuse a body whose scan did not run to completion. Nothing is known about
    /// the body, so no mode or disposition lets it pass.
    fn refuse_unscanned_body(
        &self,
        ctx: &mut RequestContext,
        direction: BodyDirection,
    ) -> PluginResult {
        if self.config.log_to_metadata {
            ctx.set_waf_metadata("waf.body_uninspected", "scan_failed");
            ctx.set_waf_metadata(
                "waf.body_uninspected_target",
                direction.as_metadata_target(),
            );
            ctx.set_waf_metadata("waf.action", "blocked");
            ctx.set_waf_metadata_if_absent("waf.block_reason", "scan_failed");
        }
        warn_sampled!(
            target: "waf",
            body_target = %direction.as_metadata_target(),
            "WAF refused a body: its scan did not complete"
        );
        PluginResult::Reject {
            status_code: 503,
            body: r#"{"error":"Service Unavailable"}"#.to_string(),
            headers: HashMap::from([("content-type".to_string(), "application/json".to_string())]),
        }
    }

    /// Run a synchronous (header/query/path/response-header) scan under the
    /// scan budget. The `RegexSet` pass cannot be interrupted, so the budget is
    /// enforced post-hoc: an over-budget scan is flagged `timed_out` so
    /// `on_scan_timeout` decides the outcome, matching the body-scan path.
    fn run_cheap_with_budget<F>(&self, scan: F) -> ScanOutcome
    where
        F: FnOnce() -> ScanOutcome,
    {
        self.scan_budget().time(scan)
    }

    /// Turn one scan outcome into this instance's decision for `phase`.
    ///
    /// `phase` is what decides whether the anomaly contribution accumulates or
    /// supersedes an earlier contribution from the same phase — see
    /// [`WafScorePhase`]. It changes nothing else about the decision.
    ///
    /// `timeout_enforces` answers "could this instance actually have REFUSED
    /// the surface this scan covered?" — the same QUESTION
    /// `on_body_too_large: fail_closed` asks, resolved for a body scan through
    /// `request_body_policy_enforces` / `response_body_policy_enforces` (which
    /// also count `on_body_too_large: block` while globally enforcing) rather
    /// than through `has_enforcing_body_policy` alone. It is read only by
    /// `on_scan_timeout: fail_closed`, and only when `outcome.timed_out` is set,
    /// so every caller evaluates the predicate behind `outcome.timed_out` and
    /// the in-budget path stays free of it.
    fn finish_scan(
        &self,
        ctx: &mut RequestContext,
        mut outcome: ScanOutcome,
        phase: WafScorePhase,
        timeout_enforces: bool,
    ) -> PluginResult {
        self.record_detection_hits(ctx, &mut outcome);
        if outcome.hits.is_empty() {
            // A replaceable phase that re-ran CLEAN retires its own previous
            // contribution: that evidence is not in the representation the
            // client receives, so it must stop counting toward this instance's
            // threshold.
            self.retire_replaceable_phase_score(ctx, phase);
            if outcome.truncated && self.config.log_to_metadata {
                ctx.set_waf_metadata("waf.scan_truncated", "true");
            }
            if outcome.timed_out {
                return self.finish_timeout(ctx, timeout_enforces);
            }
            if self.config.log_to_metadata {
                ctx.set_waf_metadata_if_absent("waf.action", "clean");
            }
            return PluginResult::Continue;
        }

        let should_block = self.record_hits(ctx, &outcome, true, phase);
        if should_block {
            // An over-budget cheap/body scan still ran to completion and
            // produced real matches, so a confirmed enforcing hit (or score
            // block) must reject regardless of `timed_out`. The block path
            // bypasses `finish_timeout`, so record the timeout flag here for
            // observability and to keep `on_scan_timeout` metadata intact.
            if outcome.timed_out && self.config.log_to_metadata {
                ctx.set_waf_metadata("waf.scan_timed_out", "true");
            }
            return self.reject();
        }
        if outcome.timed_out {
            return self.finish_timeout(ctx, timeout_enforces);
        }
        PluginResult::Continue
    }

    /// Decide a CLEAN request-body scan that missed its deadline, exactly as
    /// the final request-body hook does, without depending on how long a real
    /// scan takes. Not a production API: external tests use it to pin the
    /// `on_scan_timeout` disposition deterministically.
    #[doc(hidden)]
    pub fn finish_clean_timed_out_body_scan_for_test(
        &self,
        ctx: &mut RequestContext,
        timeout_enforces: bool,
    ) -> PluginResult {
        let outcome = ScanOutcome {
            timed_out: true,
            ..ScanOutcome::default()
        };
        self.finish_scan(ctx, outcome, WafScorePhase::Accumulating, timeout_enforces)
    }

    /// Build the configured rejection response (status, content-type, body).
    /// On TCP/UDP stream paths the proxy ignores the status/body and simply
    /// drops the connection or datagram; the `Reject` variant is what triggers
    /// that drop.
    fn reject(&self) -> PluginResult {
        PluginResult::Reject {
            status_code: self.config.reject_status_code,
            body: self.config.reject_body.clone(),
            headers: HashMap::from([(
                "content-type".to_string(),
                self.config.reject_content_type.clone(),
            )]),
        }
    }

    /// Aggregate matched stream signatures into a `(block, highest_severity,
    /// comma_joined_ids)` decision. Blocks only when enforcing globally and at
    /// least one matched signature is itself set to enforce.
    fn stream_decision(&self, hits: &[&stream::StreamSignatureMeta]) -> (bool, Severity, String) {
        let mut highest = Severity::Info;
        let mut any_enforce = false;
        let mut ids = Vec::with_capacity(hits.len());
        for hit in hits {
            highest = highest.max(hit.severity);
            any_enforce |= hit.action == RuleAction::Enforce;
            ids.push(hit.id.as_str());
        }
        let block = any_enforce && self.config.mode == GlobalMode::Enforce;
        (block, highest, ids.join(","))
    }

    /// Record stream WAF decision fields on a TCP `StreamConnectionContext` so
    /// they ride the stream transaction summary out to every logging sink.
    ///
    /// `blocked` is the decision in the *current* mode; `would_block` is whether
    /// the same condition blocks in `enforce` mode (always true for the transport
    /// guards, `any_enforce` for signatures). When blocked, the cause rides
    /// `waf.block_reason`. In `monitor` mode nothing is blocked, so an
    /// enforce-mode would-block is recorded as `waf.would_block_reason` instead —
    /// the transport guards carry no `rule_hits`, so without this an operator
    /// gauging rollout impact could not count missing-first-bytes would-blocks.
    fn record_stream_metadata(
        &self,
        ctx: &mut StreamConnectionContext,
        rule_hits: &str,
        severity: Severity,
        blocked: bool,
        would_block: bool,
        reason: &str,
    ) {
        if !self.config.log_to_metadata {
            return;
        }
        if !rule_hits.is_empty() {
            ctx.insert_metadata("waf.rule_hits".to_string(), rule_hits.to_string());
        }
        ctx.insert_metadata("waf.target".to_string(), "tcp_stream".to_string());
        ctx.insert_metadata("waf.severity".to_string(), severity.as_str().to_string());
        ctx.insert_metadata(
            "waf.action".to_string(),
            if blocked { "blocked" } else { "monitored" }.to_string(),
        );
        if blocked {
            ctx.insert_metadata("waf.block_reason".to_string(), reason.to_string());
        } else if would_block {
            ctx.insert_metadata("waf.would_block_reason".to_string(), reason.to_string());
        }
    }

    /// Emit one structured `warn!` per matched stream signature when
    /// `log_to_stdout` is configured.
    fn warn_stream_hits(
        &self,
        proxy_id: &str,
        client_ip: &str,
        transport: &str,
        hits: &[&stream::StreamSignatureMeta],
        blocked: bool,
    ) {
        if !self.config.log_to_stdout {
            return;
        }
        let globally_enforcing = self.config.mode == GlobalMode::Enforce;
        for hit in hits {
            warn_sampled!(
                target: "waf",
                proxy = %proxy_id,
                rule = %hit.id,
                severity = %hit.severity.as_str(),
                action = %hit.action.effective_log_action(globally_enforcing),
                rule_action = %hit.action,
                transport = %transport,
                client_ip = %client_ip,
                blocked = blocked,
                "WAF stream signature matched"
            );
        }
    }

    /// Decide how to handle a governed body larger than `max_scan_bytes`.
    ///
    /// Returns the (possibly truncated) slice to scan plus a `truncated` flag,
    /// or a short-circuit result. The threat this arbitrates is
    /// `GHSA-7jh9-fjqf-jcvf`: prefix-only inspection lets a client (or a
    /// compromised backend) pad `max_scan_bytes` of benign bytes and place the
    /// blocked content in the unscanned suffix, defeating a rule the operator
    /// explicitly set to enforce.
    ///
    /// - `FailClosed` (default) — reject when `direction` carries an enforcing
    ///   body policy; otherwise scan the prefix and flag truncation, so
    ///   monitor-only and observation-only deployments never start blocking.
    /// - `ScanTruncated` — documented compatibility opt-out; always scans the
    ///   prefix and forwards the rest.
    /// - `Skip` — continue unscanned.
    /// - `Block` — reject every oversize governed body while globally
    ///   enforcing, regardless of which rules enforce.
    ///
    /// Every recorded field is fixed-cardinality; no body bytes are logged.
    fn clamp_body<'a>(
        &self,
        ctx: &mut RequestContext,
        direction: BodyDirection,
        body: &'a [u8],
    ) -> Result<(&'a [u8], bool), PluginResult> {
        // Exact-boundary bodies are fully scanned: only a body strictly larger
        // than the cap is unscannable.
        if body.len() <= self.config.max_scan_bytes {
            return Ok((body, false));
        }
        if self.config.on_body_too_large == TooLargeAction::Skip {
            return Err(PluginResult::Continue);
        }
        if self.config.log_to_metadata {
            ctx.set_waf_metadata("waf.body_too_large", "true");
            ctx.set_waf_metadata("waf.body_too_large_target", direction.as_metadata_target());
        }
        let should_block = match self.config.on_body_too_large {
            // `Skip` short-circuited above; it is listed for exhaustiveness.
            TooLargeAction::Skip | TooLargeAction::ScanTruncated => false,
            TooLargeAction::FailClosed => self.has_enforcing_body_policy(direction, ctx),
            TooLargeAction::Block => self.strict_block_applies(ctx),
        };
        if should_block {
            if self.config.log_to_metadata {
                ctx.set_waf_metadata("waf.action", "blocked");
                ctx.set_waf_metadata_if_absent("waf.block_reason", "body_too_large");
            }
            if self.config.log_to_stdout {
                warn_sampled!(
                    target: "waf",
                    proxy = %proxy_id(ctx),
                    client_ip = %ctx.client_ip,
                    path = %ctx.path,
                    method = %ctx.method,
                    body_target = %direction.as_metadata_target(),
                    max_scan_bytes = self.config.max_scan_bytes,
                    "WAF body exceeds max_scan_bytes and cannot be fully inspected"
                );
            }
            return Err(self.reject());
        }
        // Not blockable (monitor mode, no enforcing body rule, or an explicit
        // compatibility opt-out): scan the prefix so the oversize body still
        // produces signal, and flag the truncation.
        Ok((&body[..self.config.max_scan_bytes], true))
    }

    /// Move detection-only hits out of `outcome` and report them on their own.
    ///
    /// What remains in `outcome.hits` is exactly the blocking posture's
    /// evidence, so a scan whose only hits are detection-only takes the clean
    /// path: it neither changes `waf.action`, `waf.severity`, `waf.target`, or
    /// `waf.rule_hits`, nor scores. The band's hits are published as
    /// `waf.detection_rule_hits` (plus `waf.detection_paranoia`), so an
    /// operator can measure what raising `paranoia_level` would flag before
    /// doing it.
    fn record_detection_hits(&self, ctx: &mut RequestContext, outcome: &mut ScanOutcome) {
        if !self.engine.compiled.detection_rules_active {
            return;
        }
        let mut detection_ids: Vec<&str> = Vec::new();
        {
            let observer: &RequestContext = ctx;
            outcome.hits.retain(|hit| {
                let rule = &self.engine.compiled.rules[hit.rule_index];
                if !rule.detection_only {
                    return true;
                }
                detection_ids.push(rule.id.as_str());
                self.warn_hit(observer, hit);
                false
            });
        }
        if detection_ids.is_empty() || !self.config.log_to_metadata {
            return;
        }
        ctx.merge_waf_metadata("waf.detection_rule_hits", &detection_ids.join(","));
        // The detection band's field NAMES, kept apart from
        // `waf.matched_fields` so each list names exactly the fields its own
        // rule-hit list came from.
        if !outcome.detection_matched_fields.is_empty() {
            ctx.merge_waf_metadata(
                "waf.detection_matched_fields",
                &outcome.detection_matched_fields.join(","),
            );
        }
        ctx.set_waf_metadata(
            "waf.detection_paranoia",
            self.config.detection_paranoia_level.to_string(),
        );
    }

    fn record_hits(
        &self,
        ctx: &mut RequestContext,
        outcome: &ScanOutcome,
        enforce_actions: bool,
        phase: WafScorePhase,
    ) -> bool {
        let mut first_blocking_rule = None;
        let mut highest = Severity::Info;
        let mut rule_ids = Vec::with_capacity(outcome.hits.len());
        let mut targets = Vec::with_capacity(outcome.hits.len());
        let mut phase_score: u32 = 0;
        for hit in &outcome.hits {
            let rule = &self.engine.compiled.rules[hit.rule_index];
            highest = highest.max(rule.severity);
            rule_ids.push(rule.id.as_str());
            if !targets.contains(&hit.target_name) {
                targets.push(hit.target_name);
            }
            if let Some(scoring) = &self.config.scoring {
                phase_score = phase_score.saturating_add(scoring.contribution(rule));
            }
            if enforce_actions
                && rule.action == RuleAction::Enforce
                && self.config.mode == GlobalMode::Enforce
                && first_blocking_rule.is_none()
            {
                first_blocking_rule = Some(rule.id.as_str());
            }
            self.warn_hit(ctx, hit);
        }

        // Accumulate across all scan phases of this instance (carried in
        // request-private per-instance state) so weak signals in the query,
        // body, and response add up to a single instance score that can cross
        // that instance's block threshold. Sibling WAF instances never share
        // this accumulator. A phase the response pipeline may re-run over a
        // revised representation supersedes its own previous contribution
        // instead (`WafScorePhase`), so one response is never scored twice.
        let total_score = self.score_phase(ctx, phase, phase_score);
        let score_block = enforce_actions
            && self.config.mode == GlobalMode::Enforce
            && total_score.is_some_and(|(total, threshold)| total >= threshold);

        if self.config.log_to_metadata {
            ctx.ensure_waf_metadata_initialized();
            if let Some(previous_highest) = ctx
                .waf_metadata_value("waf.severity")
                .and_then(|severity| parse_severity(severity).ok())
            {
                highest = highest.max(previous_highest);
            }
            ctx.merge_waf_metadata("waf.rule_hits", &rule_ids.join(","));
            ctx.merge_waf_metadata("waf.target", &targets.join(","));
            // Field NAMES only (query parameter, header, cookie), encoded and
            // bounded by the scanner; never a matched value.
            if !outcome.matched_fields.is_empty() {
                ctx.merge_waf_metadata("waf.matched_fields", &outcome.matched_fields.join(","));
            }
            ctx.set_waf_metadata("waf.severity", highest.as_str());
            ctx.set_waf_metadata("waf.paranoia", self.config.paranoia_level.to_string());
            if let Some((total, _)) = total_score {
                self.publish_instance_score_metadata(ctx, total);
            }
            if outcome.truncated {
                ctx.set_waf_metadata("waf.scan_truncated", "true");
            }
            if let Some(rule_id) = first_blocking_rule {
                ctx.set_waf_metadata_if_absent("waf.first_blocking_rule", rule_id);
                ctx.set_waf_metadata("waf.action", "blocked");
                ctx.set_waf_metadata_if_absent("waf.block_reason", "rule");
            } else if score_block {
                ctx.set_waf_metadata("waf.action", "blocked");
                ctx.set_waf_metadata_if_absent("waf.block_reason", "score");
                ctx.set_waf_metadata_if_absent("waf.scoring_instance", self.identity.as_ref());
            } else if ctx.waf_metadata_value("waf.action") != Some("blocked") {
                ctx.set_waf_metadata("waf.action", "monitored");
            }
        }

        first_blocking_rule.is_some() || score_block
    }

    /// Record `phase_score` for `phase` and report `(total, block_threshold)`
    /// when this instance participates in anomaly scoring at all.
    fn score_phase(
        &self,
        ctx: &mut RequestContext,
        phase: WafScorePhase,
        phase_score: u32,
    ) -> Option<(u32, u32)> {
        let scoring = self.config.scoring.as_ref()?;
        ctx.ensure_waf_metadata_initialized();
        let total = ctx.accumulate_waf_instance_score(
            self.instance_id,
            &self.identity,
            phase,
            phase_score,
        )?;
        Some((total, scoring.block_threshold))
    }

    /// Retire a replaceable phase's previous contribution because this run of
    /// it found nothing. A never-scoring instance stays absent; an instance that
    /// scored elsewhere keeps those independent contributions.
    fn retire_replaceable_phase_score(&self, ctx: &mut RequestContext, phase: WafScorePhase) {
        if !phase.is_replaceable() {
            return;
        }
        let Some((total, _)) = self.score_phase(ctx, phase, 0) else {
            return;
        };
        if self.config.log_to_metadata {
            self.publish_instance_score_metadata(ctx, total);
        }
    }

    /// Publish this instance's score and a deterministic multi-instance aggregate.
    ///
    /// - Always writes `waf.instances.<identity>.score` for the updating instance.
    /// - When exactly one instance has scored on this request, also writes
    ///   `waf.score` (single-policy compatibility).
    /// - When multiple instances have scored, writes sorted
    ///   `waf.instance_scores` as `id=score,...` and clears conflated `waf.score`.
    fn publish_instance_score_metadata(&self, ctx: &mut RequestContext, total: u32) {
        ctx.set_waf_metadata(self.score_metadata_key.as_ref(), total.to_string());
        if ctx
            .plugin_state()
            .is_none_or(|state| state.waf_instance_scores.len() <= 1)
        {
            ctx.set_waf_metadata("waf.score", total.to_string());
            ctx.clear_waf_metadata("waf.instance_scores");
            return;
        }
        let mut parts: Vec<(std::sync::Arc<str>, u32)> = ctx
            .plugin_state()
            .into_iter()
            .flat_map(|state| state.waf_instance_scores.values())
            .map(|state| (std::sync::Arc::clone(&state.identity), state.total()))
            .collect();
        parts.sort_unstable_by(|left, right| left.0.as_ref().cmp(right.0.as_ref()));
        let mut aggregate = String::new();
        for (index, (identity, score)) in parts.iter().enumerate() {
            if index > 0 {
                aggregate.push(',');
            }
            aggregate.push_str(identity.as_ref());
            aggregate.push('=');
            push_decimal_u32(&mut aggregate, *score);
        }
        ctx.set_waf_metadata("waf.instance_scores", aggregate);
        ctx.clear_waf_metadata("waf.score");
    }

    /// `on_scan_timeout` for a scan that completed over budget without a
    /// confirmed blocking hit.
    ///
    /// The scan itself always ran (`scan_http_body` /
    /// `run_cheap_with_budget` are both post-hoc), so this decides only the
    /// CLEAN-but-late case — the WAF inspected the surface end to end and
    /// nothing matched. `enforces` is the caller's answer to "could this surface
    /// have been refused?"; the opt-in `fail_closed` rejects exactly there and
    /// forwards a monitor-only observation, so switching a WAF to `monitor`
    /// never starts blocking on a slow scan.
    fn finish_timeout(&self, ctx: &mut RequestContext, enforces: bool) -> PluginResult {
        let block = match self.config.on_scan_timeout {
            // Unconditional except for a trusted hop: a matched
            // `global_exemptions.header_present` secret suppresses every rule
            // and every other refusing disposition, so a clean but late scan
            // of its request is not refused either.
            TimeoutAction::Block => !self.engine.exemptions.suppresses_rule_for_request(ctx),
            TimeoutAction::FailClosed => enforces,
            TimeoutAction::Allow | TimeoutAction::LogAndAllow => false,
        };
        if self.config.log_to_metadata {
            ctx.set_waf_metadata("waf.scan_timed_out", "true");
            if block {
                ctx.set_waf_metadata("waf.action", "blocked");
                ctx.set_waf_metadata_if_absent("waf.block_reason", "scan_timeout");
            } else {
                ctx.set_waf_metadata_if_absent("waf.action", "clean");
            }
        }
        // `allow` is the documented silent opt-out; every other disposition
        // records the missed deadline. Fixed-cardinality fields only.
        if !matches!(self.config.on_scan_timeout, TimeoutAction::Allow) {
            warn_sampled!(
                target: "waf",
                proxy = %proxy_id(ctx),
                client_ip = %ctx.client_ip,
                path = %ctx.path,
                method = %ctx.method,
                action = ?self.config.on_scan_timeout,
                blocked = block,
                "WAF scan timed out"
            );
        }
        if block {
            self.reject()
        } else {
            PluginResult::Continue
        }
    }

    fn warn_hit(&self, ctx: &RequestContext, hit: &RuleHit) {
        if !self.config.log_to_stdout {
            return;
        }
        let rule = &self.engine.compiled.rules[hit.rule_index];
        let globally_enforcing = self.config.mode == GlobalMode::Enforce;
        warn_sampled!(
            target: "waf",
            proxy = %proxy_id(ctx),
            rule = %rule.id,
            rule_name = %rule.name,
            severity = %rule.severity.as_str(),
            category = %rule.category,
            action = %rule.effective_log_action(globally_enforcing),
            rule_action = %rule.action,
            target_field = %hit.target_name,
            client_ip = %ctx.client_ip,
            path = %ctx.path,
            method = %ctx.method,
            "WAF rule matched"
        );
    }

    /// Whether this instance governs WebSocket application messages at all.
    ///
    /// Exactly the body-inspection posture it already applies to HTTP bodies:
    /// a WAF with no body rule set (or with body inspection disabled in both
    /// directions) keeps the pre-existing handshake-only behavior and never
    /// forces the parsed relay.
    fn websocket_message_inspection_active(&self) -> bool {
        self.requires_request_body_buffering() || self.requires_response_body_buffering()
    }

    fn response_body_eligible_for_scan(&self, content_type: Option<&str>) -> bool {
        // Response bodies with missing or malformed content-type are still
        // eligible when binary inspection is explicit; request bodies are
        // gated earlier by `should_buffer_request_body`.
        self.config.inspect_binary_body || self.should_inspect_body_content_type(content_type)
    }

    /// Whether the configured request-body policy would actually inspect this
    /// request's finalized representation.
    ///
    /// Exactly the predicate `on_final_request_body_with_context` uses to decide
    /// whether to scan, factored out so the shared request representation gate
    /// asks the same question (`GHSA-3973-47g5-4mcx`). Over-claiming here would
    /// turn benign compressed uploads into `400`s; under-claiming would let an
    /// encoded body reach the scanner as opaque octets.
    fn request_body_policy_applies(
        &self,
        ctx: &RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> bool {
        self.requires_request_body_buffering()
            && !self.engine.exemptions.request_short_circuits(ctx)
            && self.request_body_is_governed(ctx, body)
            && self.request_body_eligible_for_scan(headers.get("content-type").map(String::as_str))
    }

    /// Whether the request-body scan this instance would run could actually
    /// BLOCK the request, which is what a representation CLAIM asserts.
    ///
    /// `request_body_policy_applies` answers "would this be scanned"; claiming
    /// additionally requires a disposition that can refuse. A `monitor`-mode
    /// instance observes and logs, so an unscannable body there is a lost
    /// observation. In enforce mode, `on_body_too_large: block` is itself a
    /// blocking disposition even when every applicable body rule is monitor-only;
    /// that posture must claim encoded bodies so the cap is applied to plaintext.
    ///
    /// The `on_body_too_large: skip` exemption folds in on exactly the terms
    /// `should_buffer_request_body` uses: an operator who opted a body of this
    /// declared size out of scanning gets no scan and therefore no claim.
    fn request_body_policy_enforces(
        &self,
        ctx: &RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> bool {
        self.request_body_policy_applies(ctx, headers, body)
            && !self.request_body_scan_skipped_as_too_large(headers)
            && (self.has_enforcing_body_policy(BodyDirection::Request, ctx)
                || (self.config.on_body_too_large == TooLargeAction::Block
                    && self.strict_block_applies(ctx)))
    }

    /// The `should_buffer_request_body` size opt-out, evaluated over the
    /// FINALIZED backend-visible header map rather than the inbound one.
    ///
    /// Only a declared `Content-Length` is consulted, exactly as the buffering
    /// decision does: an absent or unparsable length is not evidence of size,
    /// and treating it as one would silently drop the claim.
    fn request_body_scan_skipped_as_too_large(&self, headers: &HashMap<String, String>) -> bool {
        self.config.on_body_too_large == TooLargeAction::Skip
            && headers
                .get("content-length")
                .and_then(|value| value.parse::<usize>().ok())
                .is_some_and(|length| length > self.config.max_scan_bytes)
    }

    /// Whether the configured response-body policy would actually scan this
    /// response's client-visible representation.
    fn response_body_policy_applies(
        &self,
        ctx: &RequestContext,
        content_type: Option<&str>,
    ) -> bool {
        self.should_buffer_response_body(ctx) && self.response_body_eligible_for_scan(content_type)
    }

    /// The response-side counterpart of [`Self::request_body_policy_enforces`]:
    /// the scan would run AND its verdict could actually refuse the response.
    /// A `monitor`-mode response scan must not turn an undecodable origin
    /// coding into a gateway `502`.
    fn response_body_policy_enforces(
        &self,
        ctx: &RequestContext,
        content_type: Option<&str>,
    ) -> bool {
        self.response_body_policy_applies(ctx, content_type)
            && self.response_body_disposition_can_refuse(ctx)
    }

    /// Whether ANY response-body disposition of this instance can refuse the
    /// response — the request side's `(enforcing rule || strict size cap)`
    /// term, mirrored.
    ///
    /// `on_body_too_large: block` rejects every oversize governed body while
    /// globally enforcing, independent of per-rule `action`, so a posture whose
    /// only blocking disposition is the strict size cap must still claim the
    /// decoded representation: otherwise `clamp_body` measures the ENCODED
    /// origin bytes and a compressed body slips under a cap its plaintext
    /// exceeds. Decided from configuration and request state alone, so the
    /// pre-content-type over-approximation can reuse it verbatim.
    fn response_body_disposition_can_refuse(&self, ctx: &RequestContext) -> bool {
        self.has_enforcing_response_body_policy(ctx)
            || (self.config.on_body_too_large == TooLargeAction::Block
                && self.strict_block_applies(ctx))
    }

    /// Whether response-header policy is configured and applies to this request.
    fn response_header_policy_applies(&self, ctx: &RequestContext) -> bool {
        self.active
            && self.config.response_inspection
            && self.engine.compiled.response_header_rules_active
            && !self.engine.exemptions.request_short_circuits(ctx)
    }
}

/// Deterministic canonical digest of a response header map.
///
/// The map is projected to `(lowercased name, value)` pairs, sorted into one
/// canonical order, and hashed as a single length-prefixed SHA-256 stream with
/// the pair COUNT bound in. That makes the digest an injective encoding of the
/// multiset of client-visible fields: iteration order cannot change it, and
/// nothing else can make two different maps digest alike.
///
/// It is deliberately NOT an XOR fold of per-pair digests. XOR is commutative
/// *and* self-cancelling, so two entries that differ only in name case — `X-Foo`
/// and `x-foo` are distinct `HashMap` keys that share one canonical name —
/// annihilate each other. A later hook could then add or remove exactly such a
/// pair, leave the digest unchanged, and suppress the required recheck.
///
/// Sorting allocates, so this is called only where header enforcement is
/// genuinely active (`response_header_policy_applies`), never on a chain with no
/// configured response-header rules.
///
/// Used only to answer "did anything change since this instance last scanned?" —
/// it is never logged, exported, or compared against attacker-supplied input.
///
/// Canonical order-independent, non-cancelling FIPS SHA-256 over sorted,
/// length-prefixed `(ascii-lowercased name, value)` pairs. Sorts borrowed
/// `(&str, &str)` pairs and lowercases names into a small stack buffer,
/// eliminating `N` per-header `String` allocations while preserving the exact
/// cryptographic digest.
fn response_header_map_digest(headers: &HashMap<String, String>) -> [u8; 32] {
    let mut canonical: Vec<(&str, &str)> = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    canonical.sort_unstable_by(|(a_name, a_val), (b_name, b_val)| {
        a_name
            .bytes()
            .map(|b| b.to_ascii_lowercase())
            .cmp(b_name.bytes().map(|b| b.to_ascii_lowercase()))
            .then_with(|| a_val.cmp(b_val))
    });
    let mut hasher = crate::fips::approved::Sha256::new();
    hasher.update((canonical.len() as u64).to_le_bytes());
    let mut lower_buf = [0u8; 64];
    for (name, value) in &canonical {
        hasher.update((name.len() as u64).to_le_bytes());
        if name.bytes().all(|b| !b.is_ascii_uppercase()) {
            hasher.update(name.as_bytes());
        } else {
            let mut rest = name.as_bytes();
            while !rest.is_empty() {
                let chunk_len = rest.len().min(lower_buf.len());
                for (dst, &src) in lower_buf[..chunk_len].iter_mut().zip(&rest[..chunk_len]) {
                    *dst = src.to_ascii_lowercase();
                }
                hasher.update(&lower_buf[..chunk_len]);
                rest = &rest[chunk_len..];
            }
        }
        hasher.update((value.len() as u64).to_le_bytes());
        hasher.update(value.as_bytes());
    }
    hasher.finalize()
}

#[async_trait]
impl Plugin for Waf {
    fn name(&self) -> &str {
        "waf"
    }

    /// `global_exemptions.header_present` values are shared secrets that
    /// suppress every rule, so transaction debugging and policy inputs must
    /// never carry them.
    fn request_headers_to_redact(&self) -> &[String] {
        &self.request_headers_to_redact
    }

    fn priority(&self) -> u16 {
        super::priority::WAF
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        if self.active {
            crate::plugins::PluginHooks::AFTER_PROXY
        } else {
            crate::plugins::PluginHooks::NONE
        }
    }

    /// WAF body rules decide in the final request-body phase, over the exact
    /// backend-visible representation. Composition admission refuses to pair
    /// this with a plugin that egresses the request before finalization on an
    /// HTTP/gRPC request-body protocol (GHSA-4vr5-4wm3-x5xv). Stream inspection
    /// on TCP/UDP does not widen that body-policy collision.
    fn enforces_finalized_request_policy(&self) -> bool {
        true
    }

    fn supported_protocols(&self) -> &'static [ProxyProtocol] {
        self.supported_protocols
    }

    fn requires_stream_first_bytes(&self) -> bool {
        self.active
            && self
                .stream
                .as_ref()
                .is_some_and(|s| s.needs_tcp_first_bytes())
    }

    fn requires_stream_first_bytes_decrypted(&self) -> bool {
        self.active
            && self
                .stream
                .as_ref()
                .is_some_and(|s| s.needs_tcp_decrypted_first_bytes())
    }

    fn stream_first_bytes_min_len(&self) -> usize {
        // Only the TLS-shape guard needs a complete prefix: it inspects the
        // leading TLS record + handshake-type bytes, so a fragmented ClientHello
        // must be reassembled to at least that length before classification, or a
        // legitimately split hello would be rejected in enforce mode. Signature
        // scanning has no minimum (it matches whatever opening bytes arrive), so
        // a guard-less config keeps the cheap single-peek behavior.
        if self.active && self.stream.as_ref().is_some_and(|s| s.tcp_require_tls) {
            TLS_CLIENT_HELLO_MIN_PREFIX
        } else {
            0
        }
    }

    fn requires_udp_datagram_hooks(&self) -> bool {
        self.active
            && self
                .stream
                .as_ref()
                .is_some_and(|s| s.needs_udp_datagrams())
    }

    /// Inspect the opening bytes of a TCP stream. Runs before backend dispatch
    /// so a block never dials an upstream. The bytes were captured into
    /// `ctx.first_bytes` by the TCP proxy (raw peek for plaintext/passthrough,
    /// decrypted prefix for TLS-terminated frontends).
    async fn on_stream_connect(&self, ctx: &mut StreamConnectionContext) -> PluginResult {
        let Some(stream) = self.stream.as_ref() else {
            return PluginResult::Continue;
        };
        if !self.active {
            return PluginResult::Continue;
        }

        // Transport-shape guard (TCP only). A TLS-terminating frontend has
        // already proven the transport (the proxy marks it `DecryptedApp`), so
        // the guard is satisfied. On a raw TCP connection the opening bytes must
        // begin a TLS ClientHello — and missing bytes (idle peek timeout / EOF)
        // fail closed, so a client cannot stall the peek and then send plaintext.
        if stream.tcp_require_tls
            && matches!(ctx.backend_scheme, BackendScheme::Tcp | BackendScheme::Tcps)
        {
            let terminated = matches!(ctx.first_bytes_kind, Some(StreamBytesKind::DecryptedApp));
            let presents_tls = ctx
                .first_bytes
                .as_ref()
                .is_some_and(|b| looks_like_tls_client_hello(b));
            if !terminated && !presents_tls {
                let blocked = self.config.mode == GlobalMode::Enforce;
                // A transport-shape miss always blocks in enforce mode, so it is
                // unconditionally a would-block for monitor-mode accounting.
                self.record_stream_metadata(
                    ctx,
                    "",
                    Severity::High,
                    blocked,
                    true,
                    "tcp_require_tls",
                );
                if self.config.log_to_stdout {
                    warn_sampled!(
                        target: "waf",
                        proxy = %ctx.proxy_id,
                        client_ip = %ctx.client_ip,
                        transport = "tcp",
                        blocked = blocked,
                        "WAF: non-TLS traffic on tcp_require_tls port"
                    );
                }
                if blocked {
                    return self.reject();
                }
                return PluginResult::Continue;
            }
        }

        // L7 signature scan over the opening bytes of a TCP stream. This is a
        // TCP-only surface: `inspect_tcp` governs the FIRST-BYTES capture, which
        // only a TCP frontend performs. A UDP/DTLS session reaches this hook to
        // be admitted and carries no first bytes at all, so evaluating the
        // branch there would fail every clean datagram session closed before its
        // own per-datagram policy (`on_udp_datagram`) ever ran (issue #5117).
        //
        // If an inspectable TCP stream produced no bytes before the bounded
        // capture deadline (idle client / EOF / read timeout), fail closed in
        // enforce mode. Otherwise a client could wait out the peek/read window
        // and send malicious first bytes after the backend relay starts.
        // Encrypted passthrough remains fail-open for signatures because the
        // gateway never has L7 plaintext to scan there.
        if ctx.frontend_transport == StreamFrontendTransport::Tcp
            && stream.inspect_tcp
            && !stream.signatures.is_empty()
        {
            let kind = ctx
                .first_bytes_kind
                .unwrap_or(StreamBytesKind::PlaintextWire);
            if kind.is_l7_inspectable() {
                let Some(bytes) = ctx.first_bytes.clone() else {
                    // Mirror the present-payload decision (`stream_decision`): a
                    // config with no enforce-action signature never rejects a
                    // match, so it must not fail closed on missing bytes either —
                    // that would block idle / server-first clients with no
                    // possible block to justify it. Only an enforce-action
                    // signature, whose hidden match we cannot rule out, fails
                    // closed.
                    if !stream.signatures.has_enforce_action() {
                        return PluginResult::Continue;
                    }
                    let blocked = self.config.mode == GlobalMode::Enforce;
                    // An enforce-action signature exists, so this is a would-block
                    // in enforce mode (recorded for monitor-mode accounting).
                    self.record_stream_metadata(
                        ctx,
                        "",
                        Severity::High,
                        blocked,
                        true,
                        "first_bytes_unavailable",
                    );
                    if self.config.log_to_stdout {
                        warn_sampled!(
                            target: "waf",
                            proxy = %ctx.proxy_id,
                            client_ip = %ctx.client_ip,
                            transport = "tcp",
                            blocked = blocked,
                            "WAF: TCP stream first bytes unavailable for signature inspection"
                        );
                    }
                    if blocked {
                        return self.reject();
                    }
                    return PluginResult::Continue;
                };
                let hits = stream.signatures.matches(&bytes);
                if !hits.is_empty() {
                    let (block, severity, ids) = self.stream_decision(&hits);
                    // `block` folds in the global mode; the monitor-mode
                    // would-block signal is whether any matched signature is
                    // enforce-action (i.e. would reject under `enforce`).
                    let would_block = hits.iter().any(|h| h.action == RuleAction::Enforce);
                    self.record_stream_metadata(
                        ctx,
                        &ids,
                        severity,
                        block,
                        would_block,
                        "signature",
                    );
                    self.warn_stream_hits(&ctx.proxy_id, &ctx.client_ip, "tcp", &hits, block);
                    if block {
                        return self.reject();
                    }
                }
            }
        }
        PluginResult::Continue
    }

    /// Inspect a UDP/DTLS datagram payload. Encrypted passthrough datagrams are
    /// skipped (not L7-inspectable). A block is a silent `Drop` (standard UDP
    /// behavior). Hits (blocked or monitored) ride the session transaction
    /// summary via `ctx.metadata_sink` (`waf.*`, default-on through
    /// `log_to_metadata`) and are additionally logged when `log_to_stdout` is set.
    async fn on_udp_datagram(&self, ctx: &UdpDatagramContext<'_>) -> UdpDatagramVerdict {
        let Some(stream) = self.stream.as_ref() else {
            return UdpDatagramVerdict::Forward;
        };
        if !self.active || !stream.inspect_udp {
            return UdpDatagramVerdict::Forward;
        }
        if !ctx.payload_kind.is_l7_inspectable() {
            return UdpDatagramVerdict::Forward;
        }
        // Inspect client→backend by default; responses only when opted in.
        if ctx.direction == UdpDatagramDirection::BackendToClient && !stream.inspect_response {
            return UdpDatagramVerdict::Forward;
        }
        let hits = stream.signatures.matches(ctx.payload);
        if hits.is_empty() {
            return UdpDatagramVerdict::Forward;
        }
        let (block, severity, ids) = self.stream_decision(&hits);
        // `block` folds in the global mode; the monitor-mode would-block signal is
        // whether any matched signature is enforce-action (would reject under
        // `enforce`). Mirrors the TCP `record_stream_metadata` accounting.
        let would_block = hits.iter().any(|h| h.action == RuleAction::Enforce);
        // Record the hit on the session transaction summary so a UDP/DTLS match
        // is observable by default — parity with the TCP `on_stream_connect` path,
        // not only when `log_to_stdout` is enabled. The per-datagram context is
        // immutable, so this rides the proxy-provided session metadata sink. A
        // session sees many datagrams, so findings are *merged* across them rather
        // than overwritten (last-hit-wins): rule ids accumulate, severity keeps its
        // max, and a `blocked` action is never downgraded by a later `monitored`
        // hit. The whole merge runs under one lock so the bidirectional datagram
        // tasks cannot race.
        if self.config.log_to_metadata
            && let Some(sink) = ctx.metadata_sink
        {
            sink.update(|meta| {
                merge_csv_into(meta, "waf.rule_hits", &ids);
                meta.insert("waf.target".to_string(), "udp_stream".to_string());
                let raise = meta
                    .get("waf.severity")
                    .and_then(|current| parse_severity(current).ok())
                    .is_none_or(|current| severity > current);
                if raise {
                    meta.insert("waf.severity".to_string(), severity.as_str().to_string());
                }
                if block {
                    meta.insert("waf.action".to_string(), "blocked".to_string());
                    meta.entry("waf.block_reason".to_string())
                        .or_insert_with(|| "signature".to_string());
                } else {
                    meta.entry("waf.action".to_string())
                        .or_insert_with(|| "monitored".to_string());
                    // Monitor mode: keep the enforce-mode would-block countable.
                    // `block`/`would_block` are mode-exclusive, so this never
                    // coexists with `waf.block_reason` in a session.
                    if would_block {
                        meta.entry("waf.would_block_reason".to_string())
                            .or_insert_with(|| "signature".to_string());
                    }
                }
            });
        }
        self.warn_stream_hits(&ctx.proxy_id, &ctx.client_ip, "udp", &hits, block);
        if block {
            UdpDatagramVerdict::Drop
        } else {
            UdpDatagramVerdict::Forward
        }
    }

    /// Opt into the parsed WebSocket relay whenever this instance governs
    /// application messages, so an upgraded session is never tunnelled past
    /// inspection as raw bytes (`GHSA-6j3m-vf5h-pgcx`).
    fn requires_ws_frame_hooks(&self) -> bool {
        self.active && self.websocket_message_inspection_active()
    }

    /// Resolve every request-scoped predicate once, at upgrade admission, and
    /// hand the relay a session-bound instance. See `waf::websocket`.
    fn bind_ws_session(self: Arc<Self>, ctx: &RequestContext) -> Option<Arc<dyn Plugin>> {
        if !self.active {
            return None;
        }
        websocket::WafWsSession::bind(self, ctx)
    }

    /// Unbound fallback. Reaching this means a relay path collected frame
    /// hooks without running `bind_ws_session`, so this instance has no
    /// admission-time policy snapshot and cannot evaluate rule conditions or
    /// exemptions. Application messages fail closed rather than forwarding
    /// unscanned; control frames keep their protocol semantics.
    async fn on_ws_frame(
        &self,
        proxy_id: &str,
        connection_id: u64,
        direction: WebSocketFrameDirection,
        message: &tokio_tungstenite::tungstenite::Message,
    ) -> Option<tokio_tungstenite::tungstenite::Message> {
        use tokio_tungstenite::tungstenite::Message;
        let is_control = matches!(
            message,
            Message::Ping(_) | Message::Pong(_) | Message::Close(_)
        );
        if is_control || !self.requires_ws_frame_hooks() {
            return None;
        }
        warn_sampled!(
            target: "waf",
            plugin = "waf",
            proxy = %proxy_id,
            connection_id,
            direction = websocket::direction_label(direction),
            "WAF WebSocket message policy is unbound for this session; closing"
        );
        Some(websocket::unbound_policy_close())
    }

    async fn authorize(&self, ctx: &mut RequestContext) -> PluginResult {
        if self.active {
            ctx.ensure_waf_metadata_initialized();
            self.observe_unlisted_content_type(ctx);
        }
        if !self.active
            || !self.config.request_inspection
            || !self.engine.compiled.request_cheap_rules_active
        {
            return PluginResult::Continue;
        }
        if self.request_is_exempt(ctx) {
            return PluginResult::Continue;
        }
        let outcome = self.run_cheap_with_budget(|| self.engine.run_cheap_scan(ctx));
        // Metadata/header/query/path scans are not disposition-aware on
        // timeout: `on_scan_timeout: fail_closed` mirrors
        // `on_body_too_large: fail_closed`, which is a BODY sizing control. This
        // surface is bounded by the frontend's header limits rather than by
        // `max_scan_bytes`, is not buffered, decoded, or clamped, and cannot be
        // made expensive by a large payload, so it has no `max_scan_bytes` to
        // size and nothing for a fail-closed latency posture to act on.
        // `on_scan_timeout: block` applies the strict deadline to every surface.
        self.finish_scan(ctx, outcome, WafScorePhase::Accumulating, false)
    }

    fn requires_request_body_buffering(&self) -> bool {
        self.active
            && self.config.request_inspection
            && self.config.request_body_inspection
            && (self.engine.compiled.request_body_rules_active
                || self.body_encoding_specials_active())
    }

    fn should_buffer_request_body(&self, ctx: &RequestContext) -> bool {
        if !self.requires_request_body_buffering()
            || self.engine.exemptions.request_short_circuits(ctx)
        {
            return false;
        }
        if !self.request_may_carry_governed_body(ctx) {
            return false;
        }
        if !self.request_body_eligible_for_scan(ctx.headers.get("content-type").map(String::as_str))
        {
            // An unlisted body is never scanned. It is buffered only when
            // `on_unlisted_content_type` would refuse a non-empty one here, so
            // the final hook decides over the exact body — including an
            // HTTP/2 or HTTP/3 body sent without `Content-Length` — and an
            // empty upload still passes. Every other unlisted body keeps the
            // streaming path. The checks above already cover the rest of
            // `unlisted_content_type_policy_applies`.
            return self.unlisted_content_type_refuses(ctx);
        }
        if self.config.on_body_too_large == TooLargeAction::Skip
            && let Some(content_length) = ctx.headers.get("content-length")
            && let Ok(length) = content_length.parse::<usize>()
            && length > self.config.max_scan_bytes
        {
            return false;
        }
        true
    }

    fn needs_request_body_bytes(&self) -> bool {
        self.requires_request_body_buffering()
    }

    fn needs_final_request_body_context(&self) -> bool {
        self.requires_request_body_buffering()
    }

    /// Claim the finalized request representation whenever the configured body
    /// policy would scan it AND could refuse it, so the shared request
    /// representation gate decodes a content coding into plaintext or fails the
    /// request closed rather than letting this scan run over opaque compressed
    /// octets (`GHSA-3973-47g5-4mcx`).
    ///
    /// Disposition-aware on purpose: claiming is a fail-closed assertion, and a
    /// `monitor`-mode instance cannot block anything. See
    /// `Waf::request_body_policy_enforces`.
    fn enforces_final_request_body_policy(
        &self,
        ctx: &RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> bool {
        self.request_body_policy_enforces(ctx, headers, body)
    }

    async fn on_final_request_body_with_context(
        &self,
        ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        if self.active {
            ctx.ensure_waf_metadata_initialized();
        }
        if !self.request_body_policy_applies(ctx, headers, body) {
            return self.decide_unlisted_content_type(ctx, headers, body);
        }
        // Scan the PLAINTEXT the backend will end up parsing, not the wire
        // octets. `inspectable_final_request_body` returns `body` itself unless
        // the gate decoded a content coding, and the gate rejected the request
        // outright if it could not — so reaching here always means these bytes
        // are the document the policy is configured about. An OWNED handle is
        // taken only on the decoded path (`clamp_body` needs `&mut ctx`, which
        // cannot coexist with a borrow of the staged view); it is an `O(1)`
        // `Bytes` clone sharing the gate's one charged allocation, not a second
        // uncharged copy of an attacker-amplified body.
        let decoded_view = ctx.inspectable_final_request_body_owned();
        let body: &[u8] = decoded_view.as_deref().unwrap_or(body);
        let (body, truncated) = match self.clamp_body(ctx, BodyDirection::Request, body) {
            Ok(value) => value,
            Err(result) => return result,
        };
        let content_type = headers.get("content-type").map(String::as_str);
        let to_scan = HttpBody {
            direction: BodyDirection::Request,
            bytes: body,
            content_type,
            truncated,
        };
        // A part of a framed gRPC body that the WAF cannot read is decided after
        // the scan (`finish_grpc_body`).
        let HttpBodyScan {
            mut outcome,
            uninspectable,
        } = match self
            .scan_http_body(ctx, to_scan, decoded_view.as_ref())
            .await
        {
            Ok(scan) => scan,
            Err(ScanFailed) => return self.refuse_unscanned_body(ctx, BodyDirection::Request),
        };
        if let Some(result) =
            self.grpc_decode_capacity_terminal(ctx, BodyDirection::Request, uninspectable)
        {
            return result;
        }
        outcome.truncated = truncated;
        // Read only by `on_scan_timeout: fail_closed`, and evaluated only on the
        // timeout path: the same question that decides whether an unscannable
        // body is a protection-mechanism failure or a lost observation also
        // decides a clean body whose scan missed its deadline (issue #5528).
        let timeout_enforces =
            outcome.timed_out && self.request_body_policy_enforces(ctx, headers, body);
        let result = self.finish_scan(ctx, outcome, WafScorePhase::Accumulating, timeout_enforces);
        self.finish_grpc_body(ctx, BodyDirection::Request, uninspectable, result)
    }

    async fn after_proxy(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        if self.active {
            ctx.ensure_waf_metadata_initialized();
        }
        if !self.active
            || !self.config.response_inspection
            || self.engine.exemptions.request_short_circuits(ctx)
        {
            return PluginResult::Continue;
        }
        if self.engine.compiled.response_header_rules_active {
            let outcome = self.run_cheap_with_budget(|| {
                self.engine.run_response_header_scan(ctx, response_headers)
            });
            // Record exactly what this instance scanned. The final client-visible
            // phase re-asserts policy only if a later hook changed the map, so an
            // untouched header set is neither rescanned nor rescored
            // (`GHSA-62jg-v563-4q23`).
            let digest = response_header_map_digest(response_headers);
            // Cheap response-header scan: post-hoc only and never body-sized,
            // so it is not disposition-aware on timeout (see `authorize`).
            let result = self.finish_scan(ctx, outcome, WafScorePhase::Accumulating, false);
            // A rejection can be rebuilt into the same header map and must be
            // scanned again by the bounded fail-closed recheck. Only successful
            // decisions are safe to memoize.
            if matches!(&result, PluginResult::Continue) {
                ctx.plugin_state_mut()
                    .waf_response_header_digests
                    .insert(self.instance_id, digest);
            }
            if !matches!(&result, PluginResult::Continue) {
                return result;
            }
        }
        if self.should_buffer_response_body(ctx)
            && !synthetic_response_omits_body(&ctx.method, response_status)
            && original_response_is_event_stream(ctx, response_headers)
        {
            return self.handle_unbounded_response_stream(ctx);
        }
        PluginResult::Continue
    }

    fn response_trailer_policy(&self) -> ResponseTrailerPolicy<'_> {
        if self.active
            && self.config.response_inspection
            && self.has_enforcing_response_header_policy()
        {
            // Response-header rules can match any field name or value. Since
            // `after_proxy` cannot inspect trailer-only fields, fail closed by
            // preventing trailer-forwarding paths from emitting that section.
            //
            // REQUEST-CONDITIONAL, not `Unbounded`: `after_proxy` returns early
            // for a `global_exemptions` match, so an exempt request never gets a
            // response-header scan and there is nothing to fail closed about —
            // it must keep its backend trailers exactly as it did before this
            // governance existed, matching
            // `requires_buffered_grpc_web_trailer_policy`. The per-request arm
            // is `request_applies_unbounded_response_trailer_policy` below.
            ResponseTrailerPolicy::RequestConditionalUnbounded
        } else {
            ResponseTrailerPolicy::None
        }
    }

    fn request_applies_unbounded_response_trailer_policy(&self, ctx: &RequestContext) -> bool {
        // Exactly the predicate that gates `after_proxy`'s response-header scan,
        // so the trailer fail-closed arm is active on precisely the requests the
        // WAF can actually enforce on. Consumer-keyed exemptions resolve only
        // after authentication, which is why the caller defers this to the
        // finalized request context.
        !self.request_is_exempt(ctx)
    }

    fn requires_buffered_grpc_web_trailer_policy(&self, ctx: &RequestContext) -> bool {
        self.active
            && self.config.response_inspection
            && self.engine.compiled.response_header_rules_active
            && !self.engine.exemptions.request_short_circuits(ctx)
    }

    fn requires_response_body_buffering(&self) -> bool {
        self.active
            && self.config.response_inspection
            && self.config.response_body_inspection
            && (self.engine.compiled.response_body_rules_active
                || self.body_encoding_specials_active())
    }

    fn should_buffer_response_body(&self, ctx: &RequestContext) -> bool {
        self.requires_response_body_buffering()
            && !request_method_omits_response_body(&ctx.method)
            && !self.engine.exemptions.request_short_circuits(ctx)
    }

    fn may_release_response_body_under_retries(&self, ctx: &RequestContext) -> bool {
        self.should_buffer_response_body(ctx)
    }

    fn should_release_response_body_under_retries(
        &self,
        ctx: &RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
    ) -> bool {
        self.should_buffer_response_body(ctx)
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
        // Narrow the pre-flight buffering decision once the response
        // content-type is known: a body whose content-type is not eligible for
        // scanning (non-allowlisted / binary with `inspect_binary_body=false`)
        // would be buffered and then skipped by `on_final_response_body`, so let
        // the proxy stream it instead of collecting bytes nothing will inspect.
        //
        // An unlisted body is buffered only when
        // `on_unlisted_response_content_type` would refuse a non-empty one, so
        // the final hook decides over the exact bytes and an empty body passes.
        self.should_buffer_response_body(ctx)
            && !synthetic_response_omits_body(&ctx.method, response_status)
            && !content_type.is_some_and(is_text_event_stream_media_type)
            && (self.response_body_eligible_for_scan(content_type)
                || self.unlisted_response_content_type_refuses(ctx))
    }

    /// Claim the buffered response so the shared representation gate decodes an
    /// origin `Content-Encoding` into plaintext — or fails the response closed —
    /// before any scan reads it (`GHSA-4vqr-427g-5cg7`).
    ///
    /// The claim is deliberately narrow on four axes, because claiming is not
    /// free: it converts an uninspectable representation into a `502`.
    ///
    /// * the configured response-body rules must actually scan this media type
    ///   on this request, AND some disposition must be able to refuse it —
    ///   an enforcing rule, or a globally enforcing `on_body_too_large: block`
    ///   whose cap must be measured against plaintext rather than the encoded
    ///   origin bytes. A `monitor`-mode instance never blocks, so an
    ///   undecodable origin coding there costs an observation, not the
    ///   response;
    /// * the ORIGIN must have declared a content coding
    ///   ([`crate::proxy::ORIGIN_ENCODED_RESPONSE_METADATA_KEY`], the pristine
    ///   pre-`after_proxy` stamp). An identity-coded response is already the
    ///   plaintext this plugin scans, so there is nothing for the gate to prove
    ///   and ordinary traffic keeps its pre-existing behavior exactly. Gateway
    ///   compression is not a reason to claim either: it now runs in the deferred
    ///   transport-encoding stage, after this plugin has decided;
    /// * framed gRPC bodies are declined. They are length-prefixed frames rather
    ///   than a document, the gate's gRPC-Web re-encode rule would reject a
    ///   translated route wholesale, and their transfer coding is `grpc-encoding`
    ///   rather than `Content-Encoding` anyway.
    fn enforces_response_body_policy(
        &self,
        ctx: &RequestContext,
        response_content_type: Option<&str>,
        _response_body: &[u8],
    ) -> bool {
        // The claim must scope the body exactly as the final scan does: a
        // finite origin body a later hook relabeled `text/event-stream` is
        // scanned under its ORIGIN media type there, so it is claimed under
        // that type here — otherwise the gate leaves an origin
        // `Content-Encoding` in place and the scan reads compressed octets.
        let scope_content_type = match relabeled_event_stream_origin(ctx, response_content_type) {
            Some(origin) => origin,
            None => response_content_type,
        };
        self.response_body_policy_enforces(ctx, scope_content_type)
            && !scope_content_type
                .is_some_and(crate::plugins::utils::body_transform::is_framed_grpc_content_type)
            && ctx
                .metadata
                .contains_key(crate::proxy::ORIGIN_ENCODED_RESPONSE_METADATA_KEY)
    }

    /// Over-approximation used before the response `Content-Type` is known.
    /// Depends only on configuration and request state, as the contract requires
    /// — including the enforcing-disposition term, which is itself decided from
    /// configuration and the request alone.
    ///
    /// `on_unlisted_response_content_type` can refuse a response this instance
    /// never scans, so its refusing disposition is part of the capability too.
    fn may_enforce_response_body_policy(&self, ctx: &RequestContext) -> bool {
        self.should_buffer_response_body(ctx)
            && (self.response_body_disposition_can_refuse(ctx)
                || self.unlisted_response_content_type_refuses(ctx))
    }

    fn enforces_final_client_visible_response_body(&self, ctx: &RequestContext) -> bool {
        self.should_buffer_response_body(ctx)
    }

    fn enforces_final_client_visible_response_headers(&self, ctx: &RequestContext) -> bool {
        self.response_header_policy_applies(ctx)
    }

    /// Re-assert WAF response-header rules over the map that actually closes.
    ///
    /// `after_proxy` runs at priority 2930, before `response_transformer` (4000)
    /// and the chain-level route response-header finalizer can
    /// `add`/`update`/`remove`/`rename` the same fields — and on the synthetic /
    /// short-circuit lifecycle that whole reject-path `after_proxy` chain is run
    /// deliberately LAST. A rename that carries a backend- or synthetic-controlled
    /// value into a protected header used to land after the only enforcing pass
    /// (`GHSA-62jg-v563-4q23`).
    ///
    /// Re-asserting is gated on the map having actually changed since this
    /// instance last scanned it, so an untouched header set is neither rescanned
    /// nor rescored, and the digest is instance-scoped so one WAF cannot consume
    /// another's marker.
    async fn finalize_client_visible_response_headers(
        &self,
        ctx: &mut RequestContext,
        _response_status: u16,
        response_headers: &HashMap<String, String>,
    ) -> PluginResult {
        if self.active {
            ctx.ensure_waf_metadata_initialized();
        }
        if !self.response_header_policy_applies(ctx) {
            return PluginResult::Continue;
        }
        let digest = response_header_map_digest(response_headers);
        if ctx
            .plugin_state()
            .and_then(|state| state.waf_response_header_digests.get(&self.instance_id))
            .is_some_and(|scanned| *scanned == digest)
        {
            return PluginResult::Continue;
        }
        let outcome = self
            .run_cheap_with_budget(|| self.engine.run_response_header_scan(ctx, response_headers));
        let result = self.finish_scan(ctx, outcome, WafScorePhase::FinalResponseHeaders, false);
        // Do not memoize refused maps: the final response pipeline deliberately
        // rechecks a rebuilt rejection, which can be byte-for-byte identical.
        if matches!(&result, PluginResult::Continue) {
            ctx.plugin_state_mut()
                .waf_response_header_digests
                .insert(self.instance_id, digest);
        }
        result
    }

    /// The authoritative WAF response BODY decision, over the exact
    /// representation the client receives.
    ///
    /// The scan previously ran in `on_final_response_body`, after `compression`
    /// (4050) had already encoded the body, so it matched gzip/Brotli octets
    /// rather than the document (`GHSA-4vqr-427g-5cg7`). This phase runs before
    /// transport encoding, and an origin coding was already decoded by the
    /// representation gate.
    async fn finalize_client_visible_response_body(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        if self.active {
            ctx.ensure_waf_metadata_initialized();
        }
        if !self.should_buffer_response_body(ctx)
            || synthetic_response_omits_body(&ctx.method, response_status)
        {
            return PluginResult::Continue;
        }
        let content_type = response_headers.get("content-type").map(String::as_str);
        // Only a PRISTINE origin event stream is unbounded and therefore never
        // judged here (`after_proxy` already applied `on_body_too_large` to
        // it). A finite body that a later hook relabeled `text/event-stream`
        // — the `sse` plugin's `wrap_non_sse_responses`, a response
        // transformer — is a bounded buffer like any other, so it is judged
        // by the scan scope of the media type the ORIGIN selected rather than
        // escaping both the response-body rules and the unlisted disposition.
        // `enforces_response_body_policy` scopes the representation claim by
        // the same rule, so an origin `Content-Encoding` was decoded (or the
        // response refused) under the origin type before this scan. The
        // origin type is copied out because the scan below needs `&mut ctx`.
        let origin_content_type: Option<Option<String>> =
            relabeled_event_stream_origin(ctx, content_type)
                .map(|origin| origin.map(str::to_owned));
        let relabeled_event_stream = origin_content_type.is_some();
        let scope_content_type: Option<&str> = match &origin_content_type {
            Some(origin) => origin.as_deref(),
            None => content_type,
        };
        if !self.response_body_eligible_for_scan(scope_content_type) {
            // A genuine origin event stream is never buffered for this policy
            // (it is unbounded), so a collected copy reaching here is not
            // judged by it.
            if !relabeled_event_stream && content_type.is_some_and(is_text_event_stream_media_type)
            {
                return PluginResult::Continue;
            }
            return self.decide_unlisted_response_content_type(ctx, body);
        }
        let (body, truncated) = match self.clamp_body(ctx, BodyDirection::Response, body) {
            Ok(value) => value,
            Err(result) => return result,
        };
        // The origin media type also decides framing and charset for a
        // relabeled body: a header-only relabel leaves the origin bytes as
        // they were.
        let to_scan = HttpBody {
            direction: BodyDirection::Response,
            bytes: body,
            content_type: scope_content_type,
            truncated,
        };
        let HttpBodyScan {
            mut outcome,
            uninspectable,
        } = match self.scan_http_body(ctx, to_scan, None).await {
            Ok(scan) => scan,
            Err(ScanFailed) => return self.refuse_unscanned_body(ctx, BodyDirection::Response),
        };
        if let Some(result) =
            self.grpc_decode_capacity_terminal(ctx, BodyDirection::Response, uninspectable)
        {
            return result;
        }
        outcome.truncated = truncated;
        // Response-side counterpart of the request-body predicate, evaluated
        // only on the timeout path.
        let timeout_enforces =
            outcome.timed_out && self.response_body_policy_enforces(ctx, scope_content_type);
        let result = self.finish_scan(
            ctx,
            outcome,
            WafScorePhase::FinalResponseBody,
            timeout_enforces,
        );
        self.finish_grpc_body(ctx, BodyDirection::Response, uninspectable, result)
    }

    /// Preserve the established final-body hook contract for direct callers.
    /// The proxy skips this compatibility hook after it has invoked the
    /// authoritative client-visible phase, so production scans once.
    async fn on_final_response_body(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        self.finalize_client_visible_response_body(ctx, response_status, response_headers, body)
            .await
    }
}

/// When a later hook relabeled a finite origin body `text/event-stream`, the
/// media type the ORIGIN selected (`Some(None)` when it sent none); `None` when
/// the live type is not an event stream, or the pristine origin response was
/// one itself. Only a stamped backend snapshot can prove a relabel; an
/// unstamped (synthetic) response is taken at its live type, exactly as
/// `original_response_is_event_stream` does.
fn relabeled_event_stream_origin<'a>(
    ctx: &'a RequestContext,
    live_content_type: Option<&str>,
) -> Option<Option<&'a str>> {
    if !live_content_type.is_some_and(is_text_event_stream_media_type)
        || !ctx
            .metadata
            .contains_key(crate::proxy::ORIGINAL_RESPONSE_METADATA_STAMPED_KEY)
    {
        return None;
    }
    let origin = ctx
        .metadata
        .get(crate::proxy::ORIGINAL_RESPONSE_CONTENT_TYPE_METADATA_KEY)
        .map(String::as_str);
    if origin.is_some_and(is_text_event_stream_media_type) {
        return None;
    }
    Some(origin)
}

fn proxy_id(ctx: &RequestContext) -> &str {
    ctx.matched_proxy
        .as_ref()
        .map(|proxy| proxy.id.as_str())
        .unwrap_or("-")
}

/// Methods whose request bodies are ALWAYS buffered and scanned by default,
/// even when the request declares no body up front (an HTTP/2 or HTTP/3 body
/// sent without `Content-Length`). A request on any other method is governed
/// too once it declares a body (`Waf::request_may_carry_governed_body`), so
/// this list widens coverage rather than gating it. `DELETE` is included
/// because RFC 9110 lets it carry content and common frameworks parse it.
fn default_body_methods() -> Vec<String> {
    vec!["POST".into(), "PUT".into(), "PATCH".into(), "DELETE".into()]
}

fn default_body_content_types() -> Vec<String> {
    vec![
        "application/json".into(),
        "text/json".into(),
        "application/x-www-form-urlencoded".into(),
        "application/xml".into(),
        "text/xml".into(),
        "text/plain".into(),
        "text/html".into(),
    ]
}

/// Union a comma-separated `value` into `map[key]`, preserving first-seen order
/// and dropping duplicates. Lets repeated stream WAF hits on one session
/// accumulate matched rule ids instead of overwriting them (last-hit-wins).
fn merge_csv_into<MS: std::hash::BuildHasher>(
    map: &mut HashMap<String, String, MS>,
    key: &str,
    value: &str,
) {
    if value.is_empty() {
        return;
    }
    let Some(existing) = map.get(key) else {
        map.insert(key.to_string(), value.to_string());
        return;
    };
    let existing = existing.clone();
    let mut ids: Vec<&str> = existing.split(',').filter(|s| !s.is_empty()).collect();
    for id in value.split(',').filter(|s| !s.is_empty()) {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    map.insert(key.to_string(), ids.join(","));
}

fn parse_global_mode(raw: &str) -> Result<GlobalMode, String> {
    match raw {
        "enforce" => Ok(GlobalMode::Enforce),
        "monitor" => Ok(GlobalMode::Monitor),
        "disabled" => Ok(GlobalMode::Disabled),
        other => Err(format!(
            "waf: `mode` must be one of enforce, monitor, disabled; got {other:?}"
        )),
    }
}

fn parse_timeout_action(raw: &str) -> Result<TimeoutAction, String> {
    match raw {
        "allow" => Ok(TimeoutAction::Allow),
        "block" => Ok(TimeoutAction::Block),
        "fail_closed" => Ok(TimeoutAction::FailClosed),
        "log_and_allow" => Ok(TimeoutAction::LogAndAllow),
        other => Err(format!(
            "waf: `on_scan_timeout` must be allow, block, fail_closed, or \
             log_and_allow; got {other:?}"
        )),
    }
}

fn parse_unlisted_content_type_action(
    field: &str,
    raw: &str,
) -> Result<UnlistedContentTypeAction, String> {
    match raw {
        "allow" => Ok(UnlistedContentTypeAction::Allow),
        "fail_closed" => Ok(UnlistedContentTypeAction::FailClosed),
        "block" => Ok(UnlistedContentTypeAction::Block),
        other => Err(format!(
            "waf: `{field}` must be allow, fail_closed, or block; got {other:?}"
        )),
    }
}

fn parse_too_large_action(raw: &str) -> Result<TooLargeAction, String> {
    match raw {
        "fail_closed" => Ok(TooLargeAction::FailClosed),
        "scan_truncated" => Ok(TooLargeAction::ScanTruncated),
        "skip" => Ok(TooLargeAction::Skip),
        "block" => Ok(TooLargeAction::Block),
        other => Err(format!(
            "waf: `on_body_too_large` must be fail_closed, scan_truncated, \
             skip, or block; got {other:?}"
        )),
    }
}

#[derive(Clone, Copy)]
struct WafInspectionSurfaces {
    request: bool,
    request_body: bool,
    response: bool,
    response_body: bool,
    /// Both `inspect_multipart` and `inspect_binary_body` are on, so every
    /// request body (including one with no `Content-Type`) is in scan scope.
    every_request_body_content_type: bool,
}

impl WafInspectionSurfaces {
    fn inspects(self, target: &RuleTarget) -> bool {
        match target {
            RuleTarget::BodyText | RuleTarget::BodyJsonPath(_) => self.request && self.request_body,
            RuleTarget::ResponseHeaders => self.response,
            RuleTarget::ResponseBody => self.response && self.response_body,
            _ => self.request,
        }
    }
}

/// Reject `mode: enforce` when no rule or separate enforcement path can block
/// on a surface that is actually enabled. Built-in rules ship monitor-only
/// unless opted in; anomaly scoring, stream transport guards, and
/// `on_body_too_large: block` are separate enforcement paths, but only when
/// they have reachable input to inspect.
fn validate_enforce_mode_has_enforcing_rules(
    mode: GlobalMode,
    compiled: &CompiledRules,
    stream: Option<&StreamWafConfig>,
    scoring: Option<&ScoringConfig>,
    surfaces: WafInspectionSurfaces,
    on_body_too_large: TooLargeAction,
    on_unlisted_content_type: UnlistedContentTypeAction,
) -> Result<(), String> {
    if mode != GlobalMode::Enforce {
        return Ok(());
    }
    if compiled
        .rules
        .iter()
        .any(|rule| surfaces.inspects(&rule.target) && rule.action == RuleAction::Enforce)
    {
        return Ok(());
    }
    if scoring.is_some_and(|scoring| {
        compiled
            .rules
            .iter()
            .any(|rule| surfaces.inspects(&rule.target) && scoring.contribution(rule) > 0)
    }) {
        return Ok(());
    }
    if stream.is_some_and(|cfg| cfg.tcp_require_tls || cfg.enforcing_signature_is_reachable()) {
        return Ok(());
    }
    if oversize_body_block_is_reachable(on_body_too_large, compiled, surfaces) {
        return Ok(());
    }
    if unlisted_content_type_block_is_reachable(on_unlisted_content_type, compiled, surfaces) {
        return Ok(());
    }
    Err(
        "waf: `mode` is `enforce` but no enabled enforcement path can block traffic. Built-in \
         rules are monitor-only by default; set `default_rule_action` to `enforce` or opt \
         rules in via `rule_modes` / `custom_rules[].action`, enable anomaly scoring over an \
         inspected HTTP rule, enable a stream enforcement rule, set `on_body_too_large` \
         to `block` on an inspected body surface, or set `on_unlisted_content_type` to \
         `block` with request-body inspection on and at least one content type left \
         unscanned"
            .to_string(),
    )
}

/// `on_body_too_large: block` rejects oversize governed HTTP bodies and
/// WebSocket application messages whenever `mode` is `enforce`, independent of
/// per-rule `action`. That is only a reachable enforcement path when the body
/// inspection hook that consults the setting can actually run — the same
/// request/response body buffering predicates the runtime uses, including the
/// body-scoped encoding specials that also pull a session into inspection.
///
/// An empty `body_methods` does not make the request side unreachable: a
/// request that declares a body is governed on every method, and
/// client-to-backend WebSocket messages ignore `body_methods` entirely.
fn oversize_body_block_is_reachable(
    on_body_too_large: TooLargeAction,
    compiled: &CompiledRules,
    surfaces: WafInspectionSurfaces,
) -> bool {
    if on_body_too_large != TooLargeAction::Block {
        return false;
    }
    let encoding_specials = compiled.find_rule_index("FE-ENCODING-001").is_some()
        || compiled.find_rule_index("FE-ENCODING-002").is_some();
    let request_hook = surfaces.request
        && surfaces.request_body
        && (compiled.request_body_rules_active || encoding_specials);
    let response_hook = surfaces.response
        && surfaces.response_body
        && (compiled.response_body_rules_active || encoding_specials);
    request_hook || response_hook
}

/// `on_unlisted_content_type: block` rejects non-empty request bodies outside
/// the scan scope whenever `mode` is `enforce`, independent of per-rule
/// `action`. It is a reachable enforcement path exactly when the request-body
/// hook that applies it can run and some body can be unlisted: with both
/// `inspect_multipart` and `inspect_binary_body` on, every content type (and a
/// missing one) is scanned, so `block` can never fire. `body_methods` does not
/// gate it: a request that declares a body is governed on every method.
/// WebSocket messages carry no `Content-Type` and never reach this setting.
fn unlisted_content_type_block_is_reachable(
    on_unlisted_content_type: UnlistedContentTypeAction,
    compiled: &CompiledRules,
    surfaces: WafInspectionSurfaces,
) -> bool {
    on_unlisted_content_type == UnlistedContentTypeAction::Block
        && !surfaces.every_request_body_content_type
        && surfaces.request
        && surfaces.request_body
        && (compiled.request_body_rules_active
            || compiled.find_rule_index("FE-ENCODING-001").is_some()
            || compiled.find_rule_index("FE-ENCODING-002").is_some())
}

fn parse_scoring(value: Option<&Value>) -> Result<Option<ScoringConfig>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let object = value
        .as_object()
        .ok_or_else(|| "waf: `scoring` must be an object".to_string())?;
    reject_unknown_keys(
        object,
        "config.scoring",
        SCORING_CONFIG_KEYS,
        "waf: `config.scoring`: ",
    )?;
    if !optional_bool(object, "enabled")?.unwrap_or(true) {
        return Ok(None);
    }
    let block_threshold = optional_u64(object, "block_threshold")?
        .map(|v| {
            u32::try_from(v).map_err(|_| "waf: `scoring.block_threshold` is too large".to_string())
        })
        .transpose()?
        .unwrap_or(7);
    if block_threshold == 0 {
        return Err("waf: `scoring.block_threshold` must be greater than zero".to_string());
    }
    // Defaults: one critical, or one high plus one medium, crosses the default
    // threshold of 7; a lone medium does not.
    let mut weights = [0u32, 2, 3, 5, 10];
    match object.get("weights") {
        None | Some(Value::Null) => {}
        Some(Value::Object(map)) => {
            for (key, raw) in map {
                let index = match key.as_str() {
                    "info" => 0,
                    "low" => 1,
                    "medium" => 2,
                    "high" => 3,
                    "critical" => 4,
                    other => {
                        return Err(format!(
                            "waf: `scoring.weights` has unknown severity {other:?}"
                        ));
                    }
                };
                weights[index] = raw
                    .as_u64()
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(|| {
                        format!("waf: `scoring.weights.{key}` must be a non-negative integer")
                    })?;
            }
        }
        Some(_) => return Err("waf: `scoring.weights` must be an object".to_string()),
    }
    Ok(Some(ScoringConfig {
        block_threshold,
        weights,
    }))
}

/// `category_modes`: bulk action per built-in rule category. Keys are
/// operator-supplied category names, validated against the built-in pack at
/// compile time.
fn parse_category_modes(value: Option<&Value>) -> Result<HashMap<String, RuleAction>, String> {
    match value {
        None | Some(Value::Null) => Ok(HashMap::new()),
        Some(Value::Object(map)) => {
            let mut parsed = HashMap::with_capacity(map.len());
            for (category, value) in map {
                let Some(raw) = value.as_str() else {
                    return Err("waf: category_modes values must be strings".to_string());
                };
                parsed.insert(category.clone(), parse_rule_action(raw, "category_modes")?);
            }
            Ok(parsed)
        }
        Some(_) => Err("waf: `category_modes` must be an object".to_string()),
    }
}

fn parse_rule_modes(value: Option<&Value>) -> Result<HashMap<String, RuleAction>, String> {
    match value {
        None | Some(Value::Null) => Ok(HashMap::new()),
        Some(Value::Object(map)) => {
            let mut parsed = HashMap::new();
            for (rule_id, value) in map {
                let Some(raw) = value.as_str() else {
                    return Err("waf: rule_modes values must be strings".to_string());
                };
                parsed.insert(rule_id.clone(), parse_rule_action(raw, "rule_modes")?);
            }
            Ok(parsed)
        }
        Some(other) => Err(format!(
            "waf: `rule_modes` must be an object, got {other:?}",
            other = other.to_string()
        )),
    }
}

fn parse_custom_rules(
    value: Option<&Value>,
    default_action: RuleAction,
) -> Result<Vec<WafRule>, String> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(values)) => values
            .iter()
            .enumerate()
            .map(|(idx, value)| {
                let path = format!("config.custom_rules[{idx}]");
                parse_custom_rule(value, default_action, &path)
                    .map_err(|error| format!("waf: `{path}`: {error}"))
            })
            .collect(),
        Some(other) => Err(format!(
            "waf: `custom_rules` must be an array, got {other:?}",
            other = other.to_string()
        )),
    }
}

/// Append a decimal `u32` without allocating an intermediate `String`.
fn push_decimal_u32(buf: &mut String, value: u32) {
    let mut digits = [0u8; 10];
    let mut remaining = value;
    let mut index = digits.len();
    loop {
        index -= 1;
        digits[index] = b'0' + (remaining % 10) as u8;
        remaining /= 10;
        if remaining == 0 {
            break;
        }
    }
    // Digits are ASCII by construction.
    buf.push_str(std::str::from_utf8(&digits[index..]).unwrap_or("0"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;

    fn body_ctx() -> RequestContext {
        let mut ctx = RequestContext::new("203.0.113.10".into(), "POST".into(), "/submit".into());
        ctx.headers
            .insert("content-type".into(), "application/json".into());
        ctx
    }

    #[test]
    fn scan_budget_timeout_enforced_hits_still_reject() {
        let plugin = Waf::new(&json!({
            "include_default_rules": false,
            "scan_budget_ms": 1,
            "on_scan_timeout": "log_and_allow",
            "custom_rules": [{
                "id": "CUSTOM-SLOW",
                "name": "slow",
                "category": "custom",
                "target": "body_text",
                "match_kind": "contains",
                "pattern": "needle",
                "action": "enforce"
            }]
        }))
        .unwrap();
        let mut ctx = body_ctx();

        let mut outcome = ScanOutcome {
            timed_out: true,
            ..ScanOutcome::default()
        };
        outcome.push(RuleHit {
            rule_index: 0,
            target_name: "request_body",
        });

        assert!(outcome.timed_out);
        let result = plugin.finish_scan(&mut ctx, outcome, WafScorePhase::Accumulating, false);

        assert!(matches!(result, PluginResult::Reject { .. }));
        assert_eq!(
            ctx.metadata.get("waf.rule_hits").map(String::as_str),
            Some("CUSTOM-SLOW")
        );
        assert_eq!(
            ctx.metadata.get("waf.scan_timed_out").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            ctx.metadata.get("waf.action").map(String::as_str),
            Some("blocked")
        );
    }

    #[tokio::test]
    async fn scan_budget_timeout_block_action_rejects() {
        let plugin = Waf::new(&json!({
            "mode": "monitor",
            "include_default_rules": false,
            "scan_budget_ms": 1,
            "on_scan_timeout": "block",
            "custom_rules": [{
                "id": "CUSTOM-SLOW",
                "name": "slow",
                "category": "custom",
                "target": "body_text",
                "match_kind": "contains",
                "pattern": "needle",
                "action": "monitor"
            }]
        }))
        .unwrap();
        let mut ctx = body_ctx();

        let outcome = plugin.scan_budget().time(|| {
            std::thread::sleep(Duration::from_millis(5));
            ScanOutcome::default()
        });
        let result = plugin.finish_scan(&mut ctx, outcome, WafScorePhase::Accumulating, false);

        assert!(matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ));
        assert_eq!(
            ctx.metadata.get("waf.scan_timed_out").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            ctx.metadata.get("waf.action").map(String::as_str),
            Some("blocked")
        );
    }

    /// A monitor-only body rule set, enough to build a WAF whose timeout
    /// disposition is the only thing under test.
    fn timeout_config(on_scan_timeout: &str) -> serde_json::Value {
        json!({
            "mode": "monitor",
            "include_default_rules": false,
            "scan_budget_ms": 1,
            "on_scan_timeout": on_scan_timeout,
            "custom_rules": [{
                "id": "CUSTOM-SLOW",
                "name": "slow",
                "category": "custom",
                "target": "body_text",
                "match_kind": "contains",
                "pattern": "needle",
                "action": "monitor"
            }]
        })
    }

    /// The published default. Issue #5528 removed the pre-scan bail, which
    /// means a timeout now only ever reports a scan that RAN and found nothing;
    /// the default therefore stays `log_and_allow` rather than turning a
    /// latency budget into a rejection lever.
    #[test]
    fn on_scan_timeout_defaults_to_log_and_allow() {
        let plugin = Waf::new(&json!({ "mode": "monitor" })).unwrap();
        assert_eq!(plugin.config.on_scan_timeout, TimeoutAction::LogAndAllow);
    }

    /// The body-scan wrapper is POST-HOC ONLY (issue #5528): a scan that blows
    /// the budget still runs, and its hits still reach the decision.
    #[tokio::test]
    async fn over_budget_body_scan_still_runs_and_keeps_its_hits() {
        let plugin = Waf::new(&timeout_config("log_and_allow")).unwrap();

        let outcome = plugin.scan_budget().time(|| {
            std::thread::sleep(Duration::from_millis(5));
            let mut outcome = ScanOutcome::default();
            outcome.push(RuleHit {
                rule_index: 0,
                target_name: "request_body",
            });
            outcome
        });

        assert!(outcome.timed_out, "an over-budget scan is still flagged");
        assert_eq!(
            outcome.hits.len(),
            1,
            "the scan ran and its hits survived the deadline"
        );
    }

    /// The complete `on_scan_timeout` table for a CLEAN over-budget scan.
    /// `enforces` is the caller's "could this surface have been refused?".
    #[test]
    fn scan_timeout_disposition_table() {
        for (action, enforces, expect_reject) in [
            ("fail_closed", true, true),
            ("fail_closed", false, false),
            ("allow", true, false),
            ("log_and_allow", true, false),
            ("block", true, true),
            ("block", false, true),
        ] {
            let plugin = Waf::new(&timeout_config(action)).unwrap();
            let mut ctx = body_ctx();
            let outcome = ScanOutcome {
                timed_out: true,
                ..ScanOutcome::default()
            };

            let result =
                plugin.finish_scan(&mut ctx, outcome, WafScorePhase::Accumulating, enforces);

            assert_eq!(
                matches!(result, PluginResult::Reject { .. }),
                expect_reject,
                "on_scan_timeout={action} enforces={enforces}"
            );
            assert_eq!(
                ctx.metadata.get("waf.scan_timed_out").map(String::as_str),
                Some("true"),
                "on_scan_timeout={action} enforces={enforces}"
            );
            let (expected_action, expected_reason) = if expect_reject {
                ("blocked", Some("scan_timeout"))
            } else {
                ("clean", None)
            };
            assert_eq!(
                ctx.metadata.get("waf.action").map(String::as_str),
                Some(expected_action),
                "on_scan_timeout={action} enforces={enforces}"
            );
            assert_eq!(
                ctx.metadata.get("waf.block_reason").map(String::as_str),
                expected_reason,
                "on_scan_timeout={action} enforces={enforces}"
            );
        }
    }

    #[test]
    fn cheap_scan_budget_flags_timeout() {
        let plugin = Waf::new(&json!({ "mode": "monitor", "scan_budget_ms": 1 })).unwrap();
        let outcome = plugin.run_cheap_with_budget(|| {
            std::thread::sleep(Duration::from_millis(5));
            ScanOutcome::default()
        });
        assert!(outcome.timed_out);
    }

    #[test]
    fn cheap_scan_budget_zero_never_times_out() {
        let plugin = Waf::new(&json!({ "mode": "monitor", "scan_budget_ms": 0 })).unwrap();
        let outcome = plugin.run_cheap_with_budget(|| {
            std::thread::sleep(Duration::from_millis(2));
            ScanOutcome::default()
        });
        assert!(!outcome.timed_out);
    }
}
