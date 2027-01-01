use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;

use super::BodyDirection;
use super::SpecialRuleIndices;
use super::decode;
use super::exemptions::CompiledExemptions;
use super::grpc::{self, GrpcMessages, GrpcUninspectable};
use super::json_doc;
use super::normalize;
use super::rules::{
    BytesRuleSet, CompiledRule, CompiledRules, Field, FieldExclusions, JsonPathMatcher,
    JsonPathRule, RuleHit, RuleRef, RuleTarget, TextRuleSet, UrlQuery, extract_ip_tokens,
};
use crate::plugins::RequestContext;
use crate::proxy::response_buffer_budget::BudgetRef;

/// The rules of one WAF instance, compiled. This is all a scan needs besides its
/// subject, and it is shared, so a scan can run on another thread.
#[derive(Debug)]
pub(super) struct ScanEngine {
    pub(super) compiled: CompiledRules,
    pub(super) exemptions: CompiledExemptions,
    pub(super) specials: SpecialRuleIndices,
    /// The methods that `FE-METHOD-001` reports.
    pub(super) disallowed_methods: Vec<String>,
}

/// What request-scoped rule predicates (`conditions`, `global_exemptions`) are
/// evaluated against for one scan.
///
/// A scan on the request's own thread reads the live request context. A scan on
/// another thread cannot borrow it, and a WebSocket session has no per-message
/// request context: it *is* one upgraded request. Both use verdicts that were
/// resolved before (`GHSA-6j3m-vf5h-pgcx`). Both arms drive the identical rule
/// engine, so a body rule behaves the same on an HTTP body of any size and on a
/// complete WebSocket message.
#[derive(Clone, Copy)]
pub(super) enum ScanSubject<'a> {
    Http(&'a RequestContext),
    Resolved(&'a RuleVerdicts),
}

/// Immutable snapshot of every request-scoped predicate for one request.
///
/// Bounded by construction: one boolean per compiled rule and one for the whole
/// request.
#[derive(Debug)]
pub(super) struct RuleVerdicts {
    /// A `global_exemptions.header_present` entry matched the request,
    /// suppressing every rule.
    pub(super) suppressed_by_request: bool,
    /// Per-compiled-rule `conditions` verdict, indexed by rule index.
    conditions: Box<[bool]>,
}

impl RuleVerdicts {
    pub(super) fn of_request(engine: &ScanEngine, ctx: &RequestContext) -> Self {
        Self {
            suppressed_by_request: engine.exemptions.suppresses_rule_for_request(ctx),
            conditions: engine
                .compiled
                .rules
                .iter()
                .map(|rule| rule.matches_conditions(ctx))
                .collect(),
        }
    }

    fn rule_applies(&self, rule_index: usize) -> bool {
        debug_assert!(
            rule_index < self.conditions.len(),
            "WAF rule verdicts indexed with a foreign rule index"
        );
        !self.suppressed_by_request
            && self
                .conditions
                .get(rule_index)
                .copied()
                // A foreign index is an internal invariant violation. Release
                // builds still fail closed by treating the condition as
                // matched rather than silently skipping an enforcing rule.
                .unwrap_or(true)
    }
}

/// `scan_budget_ms`: a POST-HOC deadline.
///
/// The scan always runs, and an over-budget scan is flagged `timed_out` so
/// `on_scan_timeout` decides what to do with a CLEAN result. Hits are never
/// discarded, so an enforcing rule that matched still rejects.
///
/// Nothing bails out before the scan (issue #5528). A pre-scan deadline check
/// meant that when the scheduler alone took longer than `scan_budget_ms` to
/// re-poll the task, the body was never inspected at all. Scheduler latency is
/// attacker-influenceable with a cheap request flood, so that turned a
/// wall-clock deadline into an on-demand way to retire an enforcing body rule.
/// The scan is already cost-bounded without it: Rust's regex crate guarantees
/// O(n) matching and the input is capped by `max_scan_bytes`, so execution time
/// is bounded by O(active_rules × max_scan_bytes) with no pathological
/// backtracking.
///
/// For the same reason the clock starts when the scan starts, on the thread that
/// runs it: a wait for a scan slot or for a thread is not the scan's own cost.
#[derive(Clone, Copy, Debug)]
pub(super) struct ScanBudget {
    deadline: Option<std::time::Duration>,
}

impl ScanBudget {
    /// `0` disables the deadline.
    pub(super) fn from_millis(millis: u64) -> Self {
        Self {
            deadline: (millis > 0).then(|| std::time::Duration::from_millis(millis)),
        }
    }

    pub(super) fn time(self, scan: impl FnOnce() -> ScanOutcome) -> ScanOutcome {
        let Some(deadline) = self.deadline else {
            return scan();
        };
        let start = std::time::Instant::now();
        let mut outcome = scan();
        if start.elapsed() >= deadline {
            outcome.timed_out = true;
        }
        outcome
    }
}

/// The part of one HTTP body that is scanned.
#[derive(Clone, Copy)]
pub(super) struct HttpBody<'a> {
    pub(super) direction: BodyDirection,
    pub(super) bytes: &'a [u8],
    pub(super) content_type: Option<&'a str>,
    /// `bytes` is only the first `max_scan_bytes` of the body.
    pub(super) truncated: bool,
}

/// What the scan of one HTTP body found.
#[derive(Debug)]
pub(super) struct HttpBodyScan {
    pub(super) outcome: ScanOutcome,
    /// Why a part of a framed gRPC body could not be read. With
    /// [`GrpcUninspectable::DecodeCapacity`] nothing was decoded or scanned.
    pub(super) uninspectable: Option<GrpcUninspectable>,
}

/// Most distinct field names one scan records in `matched_fields`.
const MAX_MATCHED_FIELDS: usize = 16;

/// Longest encoded field name recorded; a longer one ends in a bare `*`.
const MAX_MATCHED_FIELD_NAME_BYTES: usize = 128;

#[derive(Debug, Default)]
pub(super) struct ScanOutcome {
    pub hits: Vec<RuleHit>,
    pub truncated: bool,
    pub timed_out: bool,
    /// `<kind>:<name>` labels of the request/response fields accepted
    /// blocking-posture hits came from (`query`, `header`, `cookie`,
    /// `response_header`). Names only — a field VALUE is never recorded.
    /// Bounded by [`MAX_MATCHED_FIELDS`] and [`MAX_MATCHED_FIELD_NAME_BYTES`];
    /// see [`matched_field_label`].
    pub matched_fields: Vec<String>,
    /// The same labels for hits of detection-only (paranoia band) rules, kept
    /// apart so each list names exactly the fields its published rule-hit list
    /// came from.
    pub detection_matched_fields: Vec<String>,
    /// Every accepted blocking-posture hit, including a repeat of an
    /// already-recorded rule, so a scan can tell whether one field produced
    /// any hit at all.
    pub(super) accepted_hits: usize,
    /// Detection-only counterpart of `accepted_hits`.
    pub(super) accepted_detection_hits: usize,
}

/// What the JSON-path pass learned about every reading of one body.
struct JsonReadings {
    /// Some reading a backend takes as the body was read completely (or is
    /// blank): the raw bytes, a wide reading the body declares, a framed
    /// message, or the NUL-skipping reading.
    complete: bool,
    /// Some UTF-16 / UTF-32 reading found only by the BOM-less signature was
    /// read completely. A backend defaulting to UTF-8 does not take it, so
    /// it does not vouch for a NUL-skipping reading of the raw bytes.
    complete_sniffed: bool,
    /// Some reading held something neither parse could read.
    refused: bool,
    /// The most JSON-like opening among the parts that could not be read.
    refused_opening: json_doc::JsonOpening,
    /// The lenient work every reading of this body shares.
    budget: json_doc::WorkBudget,
    /// Per JSON-path rule (by position in `body_json_paths`): already hit on
    /// this body. Allocated on the first hit, so a clean body allocates
    /// nothing; with `pending` it keeps the work per reading at one check
    /// per rule, and none once every rule has hit.
    hit: Vec<bool>,
    /// JSON-path rules not yet hit on this body.
    pending: usize,
    /// A COMPLETE message of a framed RPC stream could not be read (it was
    /// refused, compressed, or lies past a framing defect). That message is
    /// a whole document whatever `max_scan_bytes` did to a later one, so its
    /// refusal is judged even when the body as a whole is only a prefix.
    complete_message_refused: bool,
}

/// How one reading's refusal is weighed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadingKind {
    /// The raw bytes, a UTF-16 / UTF-32 reading the body declares (charset or
    /// BOM), the raw bytes of a framed RPC stream as sent and with their NULs
    /// removed, or the NUL-skipping reading of an ordinary body: several such
    /// readings coexist, and a backend may take any of them.
    Alternative,
    /// A UTF-16 / UTF-32 reading found only by the BOM-less wide signature.
    /// Judged like [`Self::Alternative`], but completing it does not vouch
    /// for the raw bytes.
    SniffedCharset,
    /// One message of a framed RPC stream: the document itself, with no
    /// alternative reading, so any refusal fails closed.
    FramedMessage,
}

impl JsonReadings {
    fn for_body(length: usize, rules: usize) -> Self {
        Self {
            complete: false,
            complete_sniffed: false,
            refused: false,
            refused_opening: json_doc::JsonOpening::No,
            budget: json_doc::WorkBudget::for_body(length),
            hit: Vec::new(),
            pending: rules,
            complete_message_refused: false,
        }
    }

    fn record(&mut self, view: &json_doc::JsonView, kind: ReadingKind) {
        let Some(opening) = view.refused() else {
            match kind {
                ReadingKind::SniffedCharset => self.complete_sniffed = true,
                ReadingKind::Alternative | ReadingKind::FramedMessage => self.complete = true,
            }
            return;
        };
        let opening = match kind {
            ReadingKind::Alternative | ReadingKind::SniffedCharset => opening,
            ReadingKind::FramedMessage => {
                self.complete_message_refused = true;
                json_doc::JsonOpening::Yes
            }
        };
        self.refused = true;
        self.refused_opening = self.refused_opening.max(opening);
    }

    /// A message of a framed RPC stream the WAF cannot read (compressed): the
    /// backend decodes it, so it fails closed like any unreadable message.
    fn record_unreadable(&mut self) {
        self.refused = true;
        self.refused_opening = json_doc::JsonOpening::Yes;
        self.complete_message_refused = true;
    }

    /// The extent a refusal is judged under. A prefix scan cuts only the
    /// document the window ends in; a complete framed message that could not
    /// be read is judged as the complete document it is.
    fn judged_extent(&self, body: BodyExtent) -> BodyExtent {
        if self.complete_message_refused {
            BodyExtent::Complete
        } else {
            body
        }
    }

    fn is_hit(&self, position: usize) -> bool {
        self.hit.get(position).copied().unwrap_or(false)
    }

    fn mark_hit(&mut self, position: usize, rules: usize) {
        if self.hit.is_empty() {
            self.hit = vec![false; rules];
        }
        if let Some(slot) = self.hit.get_mut(position)
            && !*slot
        {
            *slot = true;
            self.pending = self.pending.saturating_sub(1);
        }
    }

    /// The raw bytes refused in a way only a NUL-skipping parser reads past,
    /// and the only complete reading is a signature-sniffed wide one: that
    /// reading is not what a UTF-8 backend takes, so the NUL-skipping reading
    /// must be read itself (it vouches for the raw bytes when it completes).
    fn needs_nul_skipping_reading(&self) -> bool {
        self.refused_opening == json_doc::JsonOpening::SkippingNul
            && !self.complete
            && self.complete_sniffed
    }

    /// Whether the body is JSON the rules could not read, so the rules fail
    /// closed:
    ///
    /// - a document that could not be read opens like a JSON object or array,
    ///   in any reading, whatever the declared type and whatever the other
    ///   readings did; a message of a framed stream could not be read
    ///   (including a compressed one); or the body's lenient work budget ran
    ///   out;
    /// - no reading a backend takes was read completely, and a document that
    ///   could not be read opens like a JSON container once U+0000 is skipped
    ///   between tokens (Json.NET). A signature-sniffed wide reading does not
    ///   count: it is not what a UTF-8 backend reads;
    /// - no reading at all was read completely and the `Content-Type`
    ///   declares JSON. Under a JSON declaration no sniff is needed: the
    ///   backend is told the body is JSON, and a reading the WAF cannot parse
    ///   is exactly the gap a lenient parser reads through.
    ///
    /// A complete reading is what keeps an ordinary UTF-16 / UTF-32 body open:
    /// its raw bytes are refused (a NUL follows every ASCII character) while
    /// its declared reading, or its NUL-skipping reading, parses.
    fn fail_closed(&self, content_type: Option<&str>) -> bool {
        if self.refused_opening == json_doc::JsonOpening::Yes || self.budget.exhausted() {
            return true;
        }
        if self.complete || !self.refused {
            return false;
        }
        if self.refused_opening == json_doc::JsonOpening::SkippingNul {
            return true;
        }
        !self.complete_sniffed && json_doc::media_type_declares_json(content_type)
    }
}

/// Whether a scanned body is the whole representation or only its first
/// `max_scan_bytes`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum BodyExtent {
    Complete,
    Prefix,
}

impl BodyExtent {
    pub(super) fn of(truncated: bool) -> Self {
        if truncated {
            BodyExtent::Prefix
        } else {
            BodyExtent::Complete
        }
    }
}

impl ScanOutcome {
    pub fn push(&mut self, hit: RuleHit) {
        self.push_classified(hit, false);
    }

    /// Record an accepted hit; `detection_only` selects which counter (and,
    /// for a named field, which field list) it belongs to.
    fn push_classified(&mut self, hit: RuleHit, detection_only: bool) {
        if detection_only {
            self.accepted_detection_hits = self.accepted_detection_hits.saturating_add(1);
        } else {
            self.accepted_hits = self.accepted_hits.saturating_add(1);
        }
        if !self
            .hits
            .iter()
            .any(|existing| existing.rule_index == hit.rule_index)
        {
            self.hits.push(hit);
        }
    }

    /// Record the NAME of the field an accepted hit came from. Cold path: it
    /// runs only after a rule matched.
    fn record_field(&mut self, kind: &str, name: &str, detection_only: bool) {
        let fields = if detection_only {
            &mut self.detection_matched_fields
        } else {
            &mut self.matched_fields
        };
        if fields.len() >= MAX_MATCHED_FIELDS {
            return;
        }
        let label = matched_field_label(kind, name);
        if !fields.contains(&label) {
            fields.push(label);
        }
    }

    /// [`Self::record_field`] for a per-field surface. Query parameters are
    /// recorded by `scan_query_pair`, which knows the name as the application
    /// reads it; whole-surface matches (path, method, URL, bodies) have no
    /// field name to report.
    fn record_field_of(&mut self, field: Field<'_>, detection_only: bool) {
        let (kind, name) = match field {
            Field::Header(name) => ("header", name),
            Field::ResponseHeader(name) => ("response_header", name),
            Field::Cookie(name) => ("cookie", name),
            Field::QueryParam(_) | Field::Whole | Field::Url { .. } => return,
        };
        self.record_field(kind, name, detection_only);
    }
}

/// The UTF-16 / UTF-32 readings of one body or framed message. The single
/// decode site of the shared body engine, used for both directions (and for
/// each message of a framed body), so no direction can grow a private copy.
fn wide_charset_views(body: &[u8], content_type: Option<&str>) -> normalize::WideCharsetViews {
    normalize::decode_wide_charset_body_views(body, content_type)
}

/// `<kind>:<name>` with every byte of `name` outside the RFC 3986 unreserved
/// set (`A-Z a-z 0-9 - . _ ~`) percent-encoded, so an attacker-chosen name can
/// neither inject a delimiter (`,`), a control character, nor a log-format
/// escape into transaction metadata, while an ordinary name reads verbatim.
/// A name whose encoding exceeds [`MAX_MATCHED_FIELD_NAME_BYTES`] is cut and
/// ends in a bare `*` (a literal `*` is always encoded as `%2A`).
fn matched_field_label(kind: &str, name: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut label =
        String::with_capacity(kind.len() + 1 + name.len().min(MAX_MATCHED_FIELD_NAME_BYTES) + 1);
    label.push_str(kind);
    label.push(':');
    let start = label.len();
    for byte in name.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        let encoded_len = if unreserved { 1 } else { 3 };
        if label.len() - start + encoded_len > MAX_MATCHED_FIELD_NAME_BYTES {
            label.push('*');
            return label;
        }
        if unreserved {
            label.push(char::from(byte));
        } else {
            label.push('%');
            label.push(char::from(HEX[usize::from(byte >> 4)]));
            label.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    label
}

impl ScanEngine {
    /// Whether `rule_index` applies to this subject: its `conditions` match and
    /// no `global_exemptions.header_present` entry suppresses it.
    pub(super) fn rule_applies(&self, subject: ScanSubject<'_>, rule_index: usize) -> bool {
        match subject {
            ScanSubject::Http(ctx) => {
                self.compiled.rules[rule_index].matches_conditions(ctx)
                    && !self.exemptions.suppresses_rule_for_request(ctx)
            }
            ScanSubject::Resolved(verdicts) => verdicts.rule_applies(rule_index),
        }
    }

    pub(super) fn run_cheap_scan(&self, ctx: &RequestContext) -> ScanOutcome {
        let mut outcome = ScanOutcome::default();
        let subject = ScanSubject::Http(ctx);
        let raw_query = ctx.raw_query_string();
        // The URL text of a request with a query, kept for the residual
        // encoding check, which judges it after the pairs are decoded.
        let mut query_url: Option<(String, Field<'_>)> = None;

        self.scan_text_set(
            &mut outcome,
            self.compiled.url_path.as_ref(),
            &ctx.path,
            subject,
            Field::Whole,
        );
        self.scan_cidr_rules_matching(
            &mut outcome,
            &ctx.path,
            &self.compiled.text_cidr_rules,
            subject,
            Field::Whole,
            |target| matches!(target, RuleTarget::UrlPath),
        );

        if let Some(raw_query) = raw_query {
            if !raw_query.is_empty() {
                let mut full_url = String::with_capacity(ctx.path.len() + raw_query.len() + 1);
                full_url.push_str(&ctx.path);
                full_url.push('?');
                full_url.push_str(raw_query);
                let url = Field::Url {
                    path: &ctx.path,
                    query: UrlQuery::Raw(raw_query),
                };
                self.scan_text_set(
                    &mut outcome,
                    self.compiled.full_url.as_ref(),
                    &full_url,
                    subject,
                    url,
                );
                self.scan_cidr_rules_matching(
                    &mut outcome,
                    &full_url,
                    &self.compiled.text_cidr_rules,
                    subject,
                    url,
                    |target| matches!(target, RuleTarget::FullUrl),
                );
                self.scan_encoding_specials(&mut outcome, &full_url, subject, url);
                self.scan_hpp_special(&mut outcome, raw_query, subject);
                query_url = Some((full_url, url));
            }
        } else if !ctx.query_params.is_empty() {
            let mut full_url = String::with_capacity(
                ctx.path.len()
                    + 1
                    + ctx
                        .query_params
                        .iter()
                        .map(|(key, value)| key.len() + value.len() + 2)
                        .sum::<usize>(),
            );
            full_url.push_str(&ctx.path);
            append_materialized_query(&mut full_url, &ctx.query_params);
            let url = Field::Url {
                path: &ctx.path,
                query: UrlQuery::Materialized(&ctx.query_params),
            };
            self.scan_text_set(
                &mut outcome,
                self.compiled.full_url.as_ref(),
                &full_url,
                subject,
                url,
            );
            self.scan_cidr_rules_matching(
                &mut outcome,
                &full_url,
                &self.compiled.text_cidr_rules,
                subject,
                url,
                |target| matches!(target, RuleTarget::FullUrl),
            );
            self.scan_encoding_specials(&mut outcome, &full_url, subject, url);
            query_url = Some((full_url, url));
        } else {
            let url = Field::Url {
                path: &ctx.path,
                query: UrlQuery::None,
            };
            self.scan_text_set(
                &mut outcome,
                self.compiled.full_url.as_ref(),
                &ctx.path,
                subject,
                url,
            );
            self.scan_cidr_rules_matching(
                &mut outcome,
                &ctx.path,
                &self.compiled.text_cidr_rules,
                subject,
                url,
                |target| matches!(target, RuleTarget::FullUrl),
            );
            self.scan_encoding_specials(&mut outcome, &ctx.path, subject, url);
        }

        // Scan each raw query pair even after query-param materialization so
        // duplicate-key payloads (HTTP Parameter Pollution) cannot smuggle a
        // value past `query_keys`/`query_values` rules. The parsed HashMap
        // still collapses `?q=<script>&q=ok` to `q=ok`, so relying on the
        // monitor-only HPP rule alone would miss enforced query-value rules.
        // Split on `&`/`=` first, then canonicalize each component (including
        // `%2f`) so PATHTRAV/LFI and QueryValues (SSRF-Q) see the same decoded
        // slashes without treating encoded separators as extra pairs.
        let mut residual_encoding = false;
        if let Some(raw) = raw_query {
            for pair in raw.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
                // Exclusions name the parameter as the application reads it:
                // the single percent-decode of the key, the same primary view
                // a backend's query parser produces. Only decoded when some
                // rule excludes query parameters; otherwise no rule compares
                // the name.
                let name = if self.compiled.query_exclusions_active {
                    normalize::query_component_name(raw_k)
                } else {
                    Cow::Borrowed(raw_k)
                };
                residual_encoding |=
                    self.scan_query_pair(&mut outcome, raw_k, raw_v, &name, false, subject);
                // A backend that also splits on `;` reads each `;` sub-pair as
                // a parameter of its own (issue #6579), so `?html=ok;q=<x>`
                // must not hide `q` behind an excluded `html`. Split on the
                // encoded bytes so `%3B` stays content.
                if pair.contains(';') {
                    // Every sub-pair, the first included: an anchored or
                    // `equals` rule, or a suffix filter, can decide `role=admin`
                    // differently from `role=admin;note=ok`.
                    for sub_pair in pair.split(';').filter(|sub| !sub.is_empty()) {
                        let (sub_k, sub_v) = sub_pair.split_once('=').unwrap_or((sub_pair, ""));
                        let sub_name = if self.compiled.query_exclusions_active {
                            normalize::query_component_name(sub_k)
                        } else {
                            Cow::Borrowed(sub_k)
                        };
                        residual_encoding |= self.scan_query_pair(
                            &mut outcome,
                            sub_k,
                            sub_v,
                            &sub_name,
                            false,
                            subject,
                        );
                    }
                }
            }
        } else {
            // Materialized keys are already decoded: they are the names as
            // the application reads them. Decoding one again would let a
            // stored `%68tml` (sent as `%2568tml`) match an `html` exclusion
            // that the whole-URL re-check, which compares these keys as they
            // are, does not honour.
            for (key, value) in &ctx.query_params {
                residual_encoding |=
                    self.scan_query_pair(&mut outcome, key, value, key, true, subject);
            }
        }
        // The rule targets the URL, so its false-positive filters judge the
        // same URL text as for the markers `scan_encoding_specials` finds.
        if residual_encoding
            && let Some(rule_index) = self.specials.encoding
            && let Some((full_url, url)) = &query_url
        {
            let judged = self.url_for_rule(rule_index, full_url, *url);
            self.push_special(&mut outcome, rule_index, &judged, subject, *url);
        }

        for (name, value) in &ctx.headers {
            let field = Field::Header(name.as_str());
            self.scan_text_set(
                &mut outcome,
                self.compiled.header_names.as_ref(),
                name,
                subject,
                field,
            );
            self.scan_cidr_rules_matching(
                &mut outcome,
                name,
                &self.compiled.text_cidr_rules,
                subject,
                field,
                |target| matches!(target, RuleTarget::HeaderNames),
            );
            self.scan_text_set(
                &mut outcome,
                self.compiled.header_values.as_ref(),
                value,
                subject,
                field,
            );
            self.scan_cidr_rules_matching(
                &mut outcome,
                value,
                &self.compiled.text_cidr_rules,
                subject,
                field,
                |target| header_value_target_matches(target, name),
            );
            if name == "cookie" {
                self.scan_cookies(&mut outcome, value, subject);
            }
        }

        self.scan_text_set(
            &mut outcome,
            self.compiled.method.as_ref(),
            &ctx.method,
            subject,
            Field::Whole,
        );
        self.scan_cidr_rules_matching(
            &mut outcome,
            &ctx.method,
            &self.compiled.text_cidr_rules,
            subject,
            Field::Whole,
            |target| matches!(target, RuleTarget::Method),
        );
        self.scan_method_special(&mut outcome, &ctx.method, subject);
        self.scan_method_override_special(&mut outcome, &ctx.headers, &ctx.method, subject);

        outcome
    }

    /// Scan one HTTP body. A framed gRPC / gRPC-Web body is inspected message by
    /// message (see [`grpc::split_messages`]).
    ///
    /// A gRPC-Web text body that `decode_budget` has no room for is not scanned:
    /// a scan would only read the undecoded body as unreadable messages, and a
    /// JSON-path rule reporting them would turn gateway memory pressure into a
    /// WAF block (enforcing) or a false hit (observing) on a clean body.
    pub(super) fn scan_http_body(
        &self,
        subject: ScanSubject<'_>,
        body: HttpBody<'_>,
        decode_budget: BudgetRef<'_>,
        scan_budget: ScanBudget,
    ) -> HttpBodyScan {
        let messages =
            grpc::split_messages(body.bytes, body.content_type, body.truncated, decode_budget);
        let uninspectable = messages.as_ref().and_then(GrpcMessages::uninspectable);
        let outcome = if uninspectable == Some(GrpcUninspectable::DecodeCapacity) {
            ScanOutcome::default()
        } else {
            scan_budget.time(|| {
                let extent = match body.direction {
                    BodyDirection::Request => BodyExtent::of(body.truncated),
                    // `body_json_path` rules are request-only, so the extent is
                    // unused.
                    BodyDirection::Response => BodyExtent::Complete,
                };
                self.scan_body_rules(
                    subject,
                    body.bytes,
                    body.content_type,
                    body.direction,
                    extent,
                    messages.as_ref(),
                )
            })
        };
        HttpBodyScan {
            outcome,
            uninspectable,
        }
    }

    /// Request-side body rule engine, shared by the HTTP final-request-body
    /// hook and by client→backend WebSocket application messages.
    pub(super) fn scan_request_body_rules(
        &self,
        subject: ScanSubject<'_>,
        body: &[u8],
        content_type: Option<&str>,
        extent: BodyExtent,
    ) -> ScanOutcome {
        self.scan_body_rules(
            subject,
            body,
            content_type,
            BodyDirection::Request,
            extent,
            None,
        )
    }

    /// One bounded view policy for both HTTP directions and WS messages.
    /// Admission, size limits, and the scan budget remain owned by the caller.
    ///
    /// `grpc` is the message split of a framed gRPC / gRPC-Web body: the
    /// whole-body text rules then read each message payload as well as the
    /// complete wire body, and the JSON-path pass
    /// reads each complete message as its own document (see
    /// [`Self::scan_json_path_body`]). Messages the caller already refused or
    /// recorded as uninspectable (compressed, over the count cap, after a
    /// framing defect) are not in `grpc`.
    fn scan_body_rules(
        &self,
        subject: ScanSubject<'_>,
        body: &[u8],
        content_type: Option<&str>,
        direction: BodyDirection,
        extent: BodyExtent,
        grpc: Option<&GrpcMessages<'_>>,
    ) -> ScanOutcome {
        let text_rules_active = match direction {
            BodyDirection::Request => self.compiled.request_body_text_rules_active,
            BodyDirection::Response => self.compiled.response_body_rules_active,
        };
        let mut outcome = ScanOutcome::default();
        // Encoding-only packs also consume text views.
        let text_views_active = text_rules_active
            || self.specials.encoding.is_some()
            || self.specials.overlong_utf8.is_some();
        let json_paths_active =
            direction == BodyDirection::Request && !self.compiled.body_json_paths.is_empty();
        // The whole body's wide-charset readings, decoded once and shared by
        // the JSON-path pass and the whole-body text pass.
        let body_views = if json_paths_active || text_views_active {
            wide_charset_views(body, content_type)
        } else {
            normalize::WideCharsetViews::empty()
        };
        if json_paths_active {
            self.scan_json_path_body(
                &mut outcome,
                subject,
                body,
                content_type,
                extent,
                grpc,
                &body_views,
            );
        }
        // Nothing below has a consumer unless a whole-body text rule (body
        // text, Luhn, CIDR) or a body-scoped encoding special is active: a
        // JSON-path-only policy normalizes its selected scalars above and must
        // not pay for decoding and copying the entire document as well.
        if !text_views_active {
            return outcome;
        }
        // The complete wire body is always scanned: the framing and the media
        // type are client-controlled and say nothing about the backend, so a
        // backend that ignores the envelopes consumes these raw bytes, and a
        // token may straddle a frame header. A framed body's message payloads
        // are scanned IN ADDITION, as the RPC backend reads them (a signature
        // split by a frame header is whole there). Each pass is bounded by the
        // retained body, so the text work at most doubles.
        self.scan_body_text_rules(&mut outcome, subject, body, &body_views, direction);
        if let Some(messages) = grpc {
            for payload in messages.payloads() {
                let views = wide_charset_views(payload.bytes, content_type);
                self.scan_body_text_rules(&mut outcome, subject, payload.bytes, &views, direction);
            }
        }
        outcome
    }

    /// Every whole-body text rule (bytes set, layered decode, encoding
    /// specials, Luhn, CIDR) over one body or message and its wide-charset
    /// readings.
    fn scan_body_text_rules(
        &self,
        outcome: &mut ScanOutcome,
        subject: ScanSubject<'_>,
        body: &[u8],
        transcoded_views: &normalize::WideCharsetViews,
        direction: BodyDirection,
    ) {
        let bytes = match direction {
            BodyDirection::Request => self.compiled.body_bytes.as_ref(),
            BodyDirection::Response => self.compiled.response_body_bytes.as_ref(),
        };
        self.scan_bytes_set(outcome, bytes, body, subject);
        let text = String::from_utf8_lossy(body);
        if transcoded_views.uninspectable_charset()
            && let Some(rule_index) = self.specials.encoding
        {
            self.push_special(outcome, rule_index, text.as_ref(), subject, Field::Whole);
        }
        // A declared charset adds coverage; it must not remove matches from
        // raw text or its transformations (including mixed representations).
        self.scan_body_text_view(outcome, text.as_ref(), subject, direction);
        for decoded in transcoded_views.iter() {
            self.scan_bytes_set(outcome, bytes, decoded.as_bytes(), subject);
            self.scan_body_text_view(outcome, decoded, subject, direction);
        }
    }

    /// The JSON-path pass over every admitted reading of one request body.
    ///
    /// JSON-path rules normalize selected scalars, never the whole document:
    /// normalization must not rewrite unrelated '+' values. They parse every
    /// admitted reading of the body — the raw bytes and each UTF-16 / UTF-32
    /// view — since a backend may accept any of them as JSON, and a body no
    /// reading of which parses fails closed ([`JsonReadings::fail_closed`]).
    ///
    /// A framed gRPC / gRPC-Web body (`grpc`) is read as its messages, as an
    /// RPC backend reads it: each complete message is one document with no
    /// alternative reading, so a message that does not parse fails closed. A
    /// message the WAF cannot read at all (compressed, past the count cap,
    /// after a framing defect) fails closed the same way; the message the
    /// `max_scan_bytes` window cut short is not a complete document and is not
    /// judged. Other framed media types (Connect streaming) are recognized by
    /// [`json_doc::FramedStream`]. Because the media type and framing are
    /// client-controlled and say nothing about the backend, a framed body's raw
    /// bytes are read too, as sent and as a NUL-skipping parser (Json.NET)
    /// takes them, and judged like any other reading.
    #[allow(clippy::too_many_arguments)]
    fn scan_json_path_body(
        &self,
        outcome: &mut ScanOutcome,
        subject: ScanSubject<'_>,
        body: &[u8],
        content_type: Option<&str>,
        extent: BodyExtent,
        grpc: Option<&GrpcMessages<'_>>,
        transcoded_views: &normalize::WideCharsetViews,
    ) {
        let mut readings = JsonReadings::for_body(body.len(), self.compiled.body_json_paths.len());
        let mut framed = false;
        match grpc {
            // A non-JSON codec: no reading of the body is a JSON document.
            Some(_) if !json_doc::media_type_declares_json(content_type) => framed = true,
            Some(messages) => {
                framed = true;
                for payload in messages.payloads() {
                    if payload.trailer || !payload.complete {
                        continue;
                    }
                    self.scan_json_path_rules(
                        outcome,
                        payload.bytes,
                        subject,
                        ReadingKind::FramedMessage,
                        &mut readings,
                    );
                }
                if messages.uninspectable().is_some() {
                    readings.record_unreadable();
                }
                if !messages.is_text() {
                    self.scan_framed_raw_readings(outcome, subject, body, &mut readings);
                }
            }
            None => match json_doc::FramedStream::parse(content_type, body) {
                Some(stream) if !stream.is_json_codec() => framed = true,
                Some(stream) => {
                    framed = true;
                    for message in stream.messages() {
                        match message {
                            json_doc::FramedMessage::Json(message) => self.scan_json_path_rules(
                                outcome,
                                message,
                                subject,
                                ReadingKind::FramedMessage,
                                &mut readings,
                            ),
                            json_doc::FramedMessage::Compressed => readings.record_unreadable(),
                        }
                    }
                    if !stream.is_text() {
                        self.scan_framed_raw_readings(outcome, subject, body, &mut readings);
                    }
                }
                None => self.scan_json_path_rules(
                    outcome,
                    body,
                    subject,
                    ReadingKind::Alternative,
                    &mut readings,
                ),
            },
        }
        let wide_kind = if normalize::wide_charset_is_declared(body, content_type) {
            ReadingKind::Alternative
        } else {
            ReadingKind::SniffedCharset
        };
        for decoded in transcoded_views.iter() {
            self.scan_json_path_rules(
                outcome,
                decoded.as_bytes(),
                subject,
                wide_kind,
                &mut readings,
            );
        }
        // A body whose wide reading is only sniffed: a UTF-8 backend that
        // skips NULs (Json.NET) reads the raw bytes without their NULs, a
        // different document whenever a code unit's two bytes are both
        // non-zero. Read that document too. (A framed stream already reads it
        // above.)
        if !framed && readings.needs_nul_skipping_reading() {
            let without_nuls = json_doc::without_nul_bytes(body);
            self.scan_json_path_rules(
                outcome,
                &without_nuls,
                subject,
                ReadingKind::Alternative,
                &mut readings,
            );
        }
        if readings.fail_closed(content_type) {
            self.push_unparsed_json_hits(outcome, subject, readings.judged_extent(extent));
        }
    }

    /// The raw bytes of a framed binary RPC body, as sent and with their NULs
    /// removed: the readings a backend that ignores the framing takes.
    fn scan_framed_raw_readings(
        &self,
        outcome: &mut ScanOutcome,
        subject: ScanSubject<'_>,
        body: &[u8],
        readings: &mut JsonReadings,
    ) {
        self.scan_json_path_rules(outcome, body, subject, ReadingKind::Alternative, readings);
        let without_nuls = json_doc::without_nul_bytes(body);
        self.scan_json_path_rules(
            outcome,
            &without_nuls,
            subject,
            ReadingKind::Alternative,
            readings,
        );
    }

    /// One body-text reading and, for requests, the text an XML parser joins
    /// out of it ([`super::xml_text::joined_xml_text`]).
    ///
    /// The join is taken from the reading itself and from each of its decoded
    /// variants, so a document carried inside an encoded field is covered too.
    /// A text without a comment, processing instruction or CDATA section has no
    /// join, and joins are never joined again, so the work stays a fixed
    /// multiple of the plain reading.
    fn scan_body_text_view(
        &self,
        outcome: &mut ScanOutcome,
        text: &str,
        subject: ScanSubject<'_>,
        direction: BodyDirection,
    ) {
        let join = direction == BodyDirection::Request;
        self.scan_decoded_body_text(outcome, text, subject, direction, join);
        if join && let Some(joined) = super::xml_text::joined_xml_text(text) {
            self.scan_bytes_set(
                outcome,
                self.compiled.body_bytes.as_ref(),
                joined.as_bytes(),
                subject,
            );
            self.scan_decoded_body_text(outcome, &joined, subject, direction, false);
        }
    }

    /// Layered decode, encoding specials, Luhn, and CIDR on one body text.
    /// `join_variants` also scans the XML text join of each decoded variant.
    fn scan_decoded_body_text(
        &self,
        outcome: &mut ScanOutcome,
        text: &str,
        subject: ScanSubject<'_>,
        direction: BodyDirection,
        join_variants: bool,
    ) {
        let (bytes, luhn, cidr) = match direction {
            BodyDirection::Request => (
                self.compiled.body_bytes.as_ref(),
                &self.compiled.body_luhn_rules,
                &self.compiled.body_cidr_rules,
            ),
            BodyDirection::Response => (
                self.compiled.response_body_bytes.as_ref(),
                &self.compiled.response_luhn_rules,
                &self.compiled.response_cidr_rules,
            ),
        };
        let (variants, residual_encoding) = normalize::decoded_variants_with_residual(text);
        self.scan_body_encoding_specials(outcome, text, residual_encoding, subject);
        for variant in variants {
            self.scan_bytes_set(outcome, bytes, variant.as_bytes(), subject);
            self.scan_luhn_rules(outcome, &variant, luhn, subject);
            self.scan_cidr_rules(outcome, &variant, cidr, subject);
            if join_variants && let Some(joined) = super::xml_text::joined_xml_text(&variant) {
                self.scan_bytes_set(outcome, bytes, joined.as_bytes(), subject);
                self.scan_luhn_rules(outcome, &joined, luhn, subject);
                self.scan_cidr_rules(outcome, &joined, cidr, subject);
            }
        }
        self.scan_luhn_rules(outcome, text, luhn, subject);
        self.scan_cidr_rules(outcome, text, cidr, subject);
    }

    pub(super) fn run_response_header_scan(
        &self,
        ctx: &RequestContext,
        headers: &HashMap<String, String>,
    ) -> ScanOutcome {
        let mut outcome = ScanOutcome::default();
        let subject = ScanSubject::Http(ctx);
        // One `name: value` buffer for the whole map instead of one allocation
        // per header.
        let mut line = String::new();
        for (name, value) in headers {
            line.clear();
            line.push_str(name);
            line.push_str(": ");
            line.push_str(value);
            let field = Field::ResponseHeader(name.as_str());
            self.scan_text_set(
                &mut outcome,
                self.compiled.response_headers.as_ref(),
                &line,
                subject,
                field,
            );
            self.scan_cidr_rules_matching(
                &mut outcome,
                &line,
                &self.compiled.text_cidr_rules,
                subject,
                field,
                |target| matches!(target, RuleTarget::ResponseHeaders),
            );
        }
        outcome
    }

    /// Response-side engine for HTTP bodies and backend→client WS messages.
    pub(super) fn scan_response_body_rules(
        &self,
        subject: ScanSubject<'_>,
        body: &[u8],
        content_type: Option<&str>,
    ) -> ScanOutcome {
        // `body_json_path` rules are request-only, so the extent is unused.
        self.scan_body_rules(
            subject,
            body,
            content_type,
            BodyDirection::Response,
            BodyExtent::Complete,
            None,
        )
    }

    fn scan_text_set(
        &self,
        outcome: &mut ScanOutcome,
        set: Option<&TextRuleSet>,
        value: &str,
        subject: ScanSubject<'_>,
        field: Field<'_>,
    ) {
        let Some(set) = set else {
            return;
        };
        // Almost every inspected value is clean. `is_match` stops at the first
        // match and needs no per-call `SetMatches` allocation, while `matches`
        // must run the overlapping search to the end and allocate its result;
        // on short metadata values the prefilter is ~2-3x cheaper, and a real
        // hit pays for both passes only on the rare matching value.
        if !set.set.is_match(value) {
            return;
        }
        for index in set.set.matches(value) {
            self.push_if_allowed(outcome, &set.refs[index], value, subject, field);
        }
    }

    /// Match a byte rule set over one inspection view.
    ///
    /// False-positive filtering is defined over the COMPLETE inspected target,
    /// so a body carrying a non-UTF-8 byte must be filtered exactly like a
    /// valid-UTF-8 one: the byte path used to record hits without consulting
    /// either per-rule `fp_filters` or global `fp_capture_filters`, so an
    /// operator inspecting binary or legacy-encoded content got false blocks
    /// their filter should have suppressed (issue #5118). The lossy view is
    /// materialized once per matched view — never per hit, and never for a view
    /// nothing matched — and borrows outright when the bytes are already UTF-8.
    fn scan_bytes_set(
        &self,
        outcome: &mut ScanOutcome,
        set: Option<&BytesRuleSet>,
        value: &[u8],
        subject: ScanSubject<'_>,
    ) {
        let Some(set) = set else {
            return;
        };
        // Same clean-case prefilter as `scan_text_set`.
        if !set.set.is_match(value) {
            return;
        }
        let matches = set.set.matches(value);
        let text = String::from_utf8_lossy(value);
        for index in matches {
            self.push_if_allowed(
                outcome,
                &set.refs[index],
                text.as_ref(),
                subject,
                Field::Whole,
            );
        }
    }

    fn scan_json_path_rules(
        &self,
        outcome: &mut ScanOutcome,
        body: &[u8],
        subject: ScanSubject<'_>,
        kind: ReadingKind,
        readings: &mut JsonReadings,
    ) {
        if self.compiled.body_json_paths.is_empty() || readings.pending == 0 {
            // Every JSON-path rule has already hit this body: no reading can
            // change the outcome.
            return;
        }
        // Duplicate-preserving parse: every occurrence of a repeated member
        // is inspected, so the verdict holds whichever one the backend reads.
        // Every document read is inspected, including the ones around a part
        // that could not be read.
        let view = json_doc::parse(body, &mut readings.budget);
        readings.record(&view, kind);
        let documents = view.documents();
        if documents.is_empty() {
            return;
        }
        let rules = self.compiled.body_json_paths.len();
        for (position, path_rule) in self.compiled.body_json_paths.iter().enumerate() {
            // One hit per rule is all the outcome records. Stop at it, and skip
            // a rule an earlier reading already hit, so duplicated members and
            // many framed messages cannot multiply matching or
            // hit-deduplication work.
            if readings.is_hit(position) {
                continue;
            }
            let selected = documents
                .iter()
                .flat_map(|document| json_doc::select(document, &path_rule.path));
            'occurrences: for value in selected {
                for text in json_doc::scan_texts(value) {
                    let text = text.as_ref();
                    if self.push_json_path_hit_if_matched(outcome, path_rule, text, text, subject) {
                        readings.mark_hit(position, rules);
                        break 'occurrences;
                    }
                    // `text` is already JSON-unescaped; its single-character
                    // escapes are not resolved a second time.
                    for variant in normalize::decoded_json_value_variants(text) {
                        if self.push_json_path_hit_if_matched(
                            outcome, path_rule, &variant, text, subject,
                        ) {
                            readings.mark_hit(position, rules);
                            break 'occurrences;
                        }
                    }
                }
            }
        }
    }

    /// A body JSON-path rules could not read (see [`JsonReadings::fail_closed`]).
    /// Backend parsers accept grammar `serde_json` refuses — a number beyond
    /// the `f64` range, nesting deeper than 128 levels, `NaN` / `Infinity`,
    /// comments, a trailing comma, unquoted member names, text after the
    /// document — so treating such a body as "nothing selected" would let one
    /// such token switch every JSON-path rule off. No path can be evaluated,
    /// so every applicable `body_json_path` rule records a hit
    /// and its own action, scoring, and paranoia band decide, exactly as for a
    /// match.
    ///
    /// A prefix scan (`on_body_too_large: scan_truncated`, or a non-blocking
    /// configuration's prefix observation) cuts the document short, so its
    /// view is unparsed by construction and is not judged here.
    fn push_unparsed_json_hits(
        &self,
        outcome: &mut ScanOutcome,
        subject: ScanSubject<'_>,
        extent: BodyExtent,
    ) {
        if extent == BodyExtent::Prefix {
            return;
        }
        for path_rule in &self.compiled.body_json_paths {
            if self.rule_applies(subject, path_rule.rule_index) {
                outcome.push(RuleHit {
                    rule_index: path_rule.rule_index,
                    target_name: path_rule.target_name,
                });
            }
        }
    }

    /// Records the rule's hit when it matches; returns whether it did.
    fn push_json_path_hit_if_matched(
        &self,
        outcome: &mut ScanOutcome,
        path_rule: &JsonPathRule,
        match_value: &str,
        fp_filter_target: &str,
        subject: ScanSubject<'_>,
    ) -> bool {
        let matched =
            self.json_path_rule_matches(path_rule, match_value, fp_filter_target, subject);
        if matched {
            outcome.push(RuleHit {
                rule_index: path_rule.rule_index,
                target_name: path_rule.target_name,
            });
        }
        matched
    }

    fn json_path_rule_matches(
        &self,
        path_rule: &JsonPathRule,
        match_value: &str,
        fp_filter_target: &str,
        subject: ScanSubject<'_>,
    ) -> bool {
        let rule = &self.compiled.rules[path_rule.rule_index];
        let matched = match &path_rule.matcher {
            JsonPathMatcher::Regex(regex) => regex.is_match(match_value),
            JsonPathMatcher::Luhn => contains_luhn_candidate(match_value),
            JsonPathMatcher::Cidr => rule
                .cidr
                .is_some_and(|cidr| extract_ip_tokens(match_value).any(|ip| cidr.matches(ip))),
        };
        matched
            && self.rule_applies(subject, path_rule.rule_index)
            && !self.exemptions.suppresses_value(fp_filter_target)
            && !rule.suppresses_text(fp_filter_target)
    }

    /// Scan each `name=value` cookie crumb as sent AND as decoded.
    ///
    /// Frameworks disagree about cookie values: the Servlet API and Go's
    /// `net/http` hand the application the raw octets, while PHP (`urldecode`,
    /// so `+` is a space), Express `cookie-parser` (`decodeURIComponent`), and
    /// Rails unescape them first. A WAF that only scans the raw crumb misses
    /// `pref=%3Cscript%3E`; one that only scans the decoded form misses a raw
    /// payload a non-decoding backend reads verbatim. So the raw crumb is
    /// always scanned and every distinct decoded view is scanned beside it.
    /// Cookie views are percent decodes (`%XX`, `%uXXXX`, `+` as a space and,
    /// Express-style, as `+`, and the bounded layered percent decode), plus
    /// the code-point escapes (`\uXXXX`, `\xXX`) and quote/slash/backslash
    /// escapes (`\"`, `\'`, `\/`, `\\`) of an Express `j:` JSON cookie.
    /// Control escapes and HTML entities are not cookie encodings, and
    /// resolving a `j:` cookie's `\n` would introduce a control character.
    /// Splitting on `;` happens first, so an encoded `%3B` cannot forge an
    /// extra crumb. A crumb with nothing to decode costs no allocation.
    fn scan_cookies(&self, outcome: &mut ScanOutcome, header: &str, subject: ScanSubject<'_>) {
        if !self.compiled.cookie_rules_active {
            return;
        }
        for cookie in header.split(';') {
            let cookie = cookie.trim();
            if cookie.is_empty() {
                continue;
            }
            // One field per crumb, named from the RAW crumb, shared by every
            // decoded view: a view's own decoded name (`prefs%3D=…` reads as
            // `prefs`) must not pick up an exclusion the raw crumb does not
            // name.
            let field = Field::Cookie(cookie_name(cookie));
            self.scan_cookie_view(outcome, cookie, subject, field);
            let views = normalize::canonical_cookie_views(cookie);
            for view in views.iter().filter(|view| *view != cookie) {
                self.scan_cookie_view(outcome, view, subject, field);
            }
        }
    }

    fn scan_cookie_view(
        &self,
        outcome: &mut ScanOutcome,
        cookie: &str,
        subject: ScanSubject<'_>,
        field: Field<'_>,
    ) {
        self.scan_text_set(
            outcome,
            self.compiled.cookies.as_ref(),
            cookie,
            subject,
            field,
        );
        self.scan_cidr_rules_matching(
            outcome,
            cookie,
            &self.compiled.text_cidr_rules,
            subject,
            field,
            |target| matches!(target, RuleTarget::Cookies),
        );
    }

    /// `key_is_decoded` is true for a materialized query map, whose keys are
    /// already the names the application reads; a raw pair's key is decoded
    /// once (only when it produced a hit) for the `matched_fields` record.
    ///
    /// Returns whether the name or the value holds an encoding stacked deeper
    /// than the decode cap in a parameter the encoding rule does not exclude.
    /// The query rules never see the literal text of such a component, so the
    /// caller reports it as encoding evasion.
    fn scan_query_pair(
        &self,
        outcome: &mut ScanOutcome,
        raw_key: &str,
        raw_value: &str,
        name: &str,
        key_is_decoded: bool,
        subject: ScanSubject<'_>,
    ) -> bool {
        let accepted_before = (outcome.accepted_hits, outcome.accepted_detection_hits);
        // One shared decode: split components are already isolated, then
        // `canonical_query_component_views` percent-decodes `%2f` and produces
        // the bounded layered variants. PATHTRAV/LFI (canonical_query_values)
        // and QueryValues including SSRF-Q must scan those same views — not a
        // second, weaker decode of the already-normalized string.
        let (key_views, key_residual) = normalize::canonical_query_component_views(raw_key);
        let (value_views, value_residual) = normalize::canonical_query_component_views(raw_value);
        let field = Field::QueryParam(name);
        for key in key_views.iter() {
            self.scan_text_set(
                outcome,
                self.compiled.query_keys.as_ref(),
                key,
                subject,
                field,
            );
            self.scan_cidr_rules_matching(
                outcome,
                key,
                &self.compiled.text_cidr_rules,
                subject,
                field,
                |target| matches!(target, RuleTarget::QueryKeys),
            );
        }
        for value in value_views.iter() {
            self.scan_query_value(outcome, value, subject, field);
            self.scan_text_set(
                outcome,
                self.compiled.canonical_query_values.as_ref(),
                value,
                subject,
                field,
            );
        }
        let blocking_hit = outcome.accepted_hits != accepted_before.0;
        let detection_hit = outcome.accepted_detection_hits != accepted_before.1;
        if blocking_hit || detection_hit {
            let label_name = if key_is_decoded {
                Cow::Borrowed(raw_key)
            } else {
                normalize::query_component_name(raw_key)
            };
            if blocking_hit {
                outcome.record_field("query", &label_name, false);
            }
            if detection_hit {
                outcome.record_field("query", &label_name, true);
            }
        }
        (key_residual || value_residual)
            && self
                .specials
                .encoding
                .is_some_and(|rule| self.field_permits(&self.compiled.rules[rule], field))
    }

    fn scan_query_value(
        &self,
        outcome: &mut ScanOutcome,
        value: &str,
        subject: ScanSubject<'_>,
        field: Field<'_>,
    ) {
        self.scan_text_set(
            outcome,
            self.compiled.query_values.as_ref(),
            value,
            subject,
            field,
        );
        self.scan_cidr_rules_matching(
            outcome,
            value,
            &self.compiled.text_cidr_rules,
            subject,
            field,
            |target| matches!(target, RuleTarget::QueryValues),
        );
    }

    fn scan_luhn_rules(
        &self,
        outcome: &mut ScanOutcome,
        value: &str,
        rule_indices: &[usize],
        subject: ScanSubject<'_>,
    ) {
        if rule_indices.is_empty() || !contains_luhn_candidate(value) {
            return;
        }
        for &rule_index in rule_indices {
            let rule = &self.compiled.rules[rule_index];
            if self.rule_applies(subject, rule_index)
                && !self.exemptions.suppresses_value(value)
                && !rule.suppresses_text(value)
            {
                outcome.push(RuleHit {
                    rule_index,
                    target_name: rule.target.log_target(),
                });
            }
        }
    }

    fn scan_cidr_rules(
        &self,
        outcome: &mut ScanOutcome,
        value: &str,
        rule_indices: &[usize],
        subject: ScanSubject<'_>,
    ) {
        self.scan_cidr_rules_matching(outcome, value, rule_indices, subject, Field::Whole, |_| {
            true
        });
    }

    fn scan_cidr_rules_matching<F>(
        &self,
        outcome: &mut ScanOutcome,
        value: &str,
        rule_indices: &[usize],
        subject: ScanSubject<'_>,
        field: Field<'_>,
        target_matches: F,
    ) where
        F: Fn(&RuleTarget) -> bool,
    {
        if rule_indices.is_empty() {
            return;
        }
        let mut ips: Option<Vec<IpAddr>> = None;
        for &rule_index in rule_indices {
            let rule = &self.compiled.rules[rule_index];
            let Some(cidr) = rule.cidr else {
                continue;
            };
            if !target_matches(&rule.target) {
                continue;
            }
            let ips = ips.get_or_insert_with(|| extract_ip_tokens(value).collect());
            if ips.is_empty() {
                return;
            }
            if ips.iter().any(|ip| cidr.matches(*ip))
                && self.rule_applies(subject, rule_index)
                && !self.exemptions.suppresses_value(value)
                && !rule.suppresses_text(value)
                && self.field_permits(rule, field)
            {
                self.push_hit(
                    outcome,
                    RuleHit {
                        rule_index,
                        target_name: rule.target.log_target(),
                    },
                    field,
                );
            }
        }
    }

    /// URL-side encoding specials. `url` lets a special with query-parameter
    /// exclusions judge the URL without its excluded pairs. As on the body
    /// side, double-encoding and percent-null markers belong to FE-ENCODING-001
    /// and overlong UTF-8 only to FE-ENCODING-002, so one marker is scored
    /// once and each rule's mode, override, or disablement governs its own
    /// markers. An encoding stacked deeper than the decode cap in a query name
    /// or value is found by `scan_query_pair`, which decodes the pairs anyway.
    fn scan_encoding_specials(
        &self,
        outcome: &mut ScanOutcome,
        value: &str,
        subject: ScanSubject<'_>,
        url: Field<'_>,
    ) {
        // Every encoding special matches `%`-prefixed sequences; skip all three
        // marker scans and any `url_for_rule` rebuild when `%` is absent.
        if memchr::memchr(b'%', value.as_bytes()).is_none() {
            return;
        }
        if let Some(rule_index) = self.specials.encoding {
            let judged = self.url_for_rule(rule_index, value, url);
            if decode::has_double_encoded_marker(&judged) || decode::has_percent_null_byte(&judged)
            {
                self.push_special(outcome, rule_index, &judged, subject, url);
            }
        }
        if let Some(rule_index) = self.specials.overlong_utf8 {
            let judged = self.url_for_rule(rule_index, value, url);
            if decode::has_overlong_utf8_marker(&judged) {
                self.push_special(outcome, rule_index, &judged, subject, url);
            }
        }
    }

    /// The URL text a whole-URL rule judges: `full_url` itself, or — for a
    /// rule with query-parameter exclusions — the URL rebuilt without the
    /// excluded pairs. Allocates only for such a rule.
    fn url_for_rule<'u>(
        &self,
        rule_index: usize,
        full_url: &'u str,
        url: Field<'_>,
    ) -> Cow<'u, str> {
        match (&self.compiled.rules[rule_index].exclusions, url) {
            (Some(exclusions), Field::Url { path, query })
                if !exclusions.query_params.is_empty() =>
            {
                Cow::Owned(url_without_excluded_params(path, query, exclusions))
            }
            _ => Cow::Borrowed(full_url),
        }
    }

    /// Whether `rule`'s field exclusions let a match on `field` count.
    ///
    /// A per-field match (header, cookie, query parameter) is dropped when its
    /// field is excluded. A whole-URL match cannot be attributed to one
    /// pair, so a rule with query-parameter exclusions re-runs its own matcher
    /// over the URL rebuilt without the excluded pairs: the hit counts only if
    /// the rule still matches the rest of the request.
    fn field_permits(&self, rule: &CompiledRule, field: Field<'_>) -> bool {
        let Some(exclusions) = &rule.exclusions else {
            return true;
        };
        match field {
            Field::Whole => true,
            Field::Header(name) | Field::ResponseHeader(name) => !exclusions.excludes_header(name),
            Field::QueryParam(name) => !exclusions.excludes_query_param(name),
            Field::Cookie(name) => !exclusions.excludes_cookie(name),
            Field::Url { path, query } => {
                if exclusions.query_params.is_empty() {
                    return true;
                }
                let url = url_without_excluded_params(path, query, exclusions);
                if let Some(matcher) = &rule.url_recheck {
                    matcher.is_match(&url)
                } else if let Some(cidr) = rule.cidr {
                    extract_ip_tokens(&url).any(|ip| cidr.matches(ip))
                } else {
                    // Encoding specials re-verify through `url_for_rule` before
                    // they reach here; nothing else lacks a re-check matcher.
                    true
                }
            }
        }
    }

    /// Body-scoped counterpart to `scan_encoding_specials`. The FE-ENCODING
    /// special only inspects the URL/path, but the same evasions appear in
    /// bodies: overlong-UTF8 / double-encoding / null-byte markers that
    /// `percent_decode_plus` cannot losslessly recover (it collapses invalid
    /// UTF-8 to U+FFFD), and encodings stacked deeper than the layered-decode
    /// round cap so the decoded payload never reaches the body regex set. Flag
    /// both against the raw body text so they are surfaced through the same
    /// rules as URL-side checks rather than silently forwarded. Double-encoding,
    /// percent-null, and beyond-cap residuals use FE-ENCODING-001; overlong
    /// UTF-8 uses FE-ENCODING-002 so per-rule modes and overrides remain
    /// effective.
    ///
    /// `residual_encoding` is the beyond-cap signal reported by
    /// `decoded_variants_with_residual`, threaded in so the layered decode runs
    /// once for both the variant set and this check.
    fn scan_body_encoding_specials(
        &self,
        outcome: &mut ScanOutcome,
        text: &str,
        residual_encoding: bool,
        subject: ScanSubject<'_>,
    ) {
        let percent_markers_present = memchr::memchr(b'%', text.as_bytes()).is_some();
        if let Some(rule_index) = self.specials.encoding {
            let flagged = residual_encoding
                || (percent_markers_present
                    && (decode::has_double_encoded_marker(text)
                        || decode::has_percent_null_byte(text)));
            if flagged {
                self.push_special(outcome, rule_index, text, subject, Field::Whole);
            }
        }
        // The marker helpers all look for `%`-prefixed sequences, so skip their
        // (up to MiB-sized) byte scans entirely when the body contains no `%`.
        if percent_markers_present
            && let Some(rule_index) = self.specials.overlong_utf8
            && decode::has_overlong_utf8_marker(text)
        {
            self.push_special(outcome, rule_index, text, subject, Field::Whole);
        }
    }

    fn scan_hpp_special(
        &self,
        outcome: &mut ScanOutcome,
        raw_query: &str,
        subject: ScanSubject<'_>,
    ) {
        if let Some(rule_index) = self.specials.hpp {
            // An excluded parameter may legitimately repeat (`ids=1&ids=2`),
            // so its pairs are dropped before duplicates are compared. Each
            // separator convention is judged on its own retained pairs, and
            // false-positive filters see that same text: `&` only, then `&`
            // plus `;` for backends that also split on `;` (issue #6579). A
            // conflict that survives suppression under either convention is
            // enforced.
            let exclusions = self.compiled.rules[rule_index]
                .exclusions
                .as_ref()
                .filter(|exclusions| !exclusions.query_params.is_empty());
            let kept = |pair: &&str| {
                exclusions.is_none_or(|exclusions| {
                    let raw_key = pair.split_once('=').map_or(*pair, |(key, _)| key);
                    !exclusions.excludes_query_param(&normalize::query_component_name(raw_key))
                })
            };
            if decode::has_conflicting_duplicate_among(raw_query.split('&').filter(kept)) {
                // Filters see exactly the pairs conflict detection judged.
                let judged = match exclusions {
                    Some(_) => Cow::Owned(
                        raw_query
                            .split('&')
                            .filter(|pair| !pair.is_empty())
                            .filter(kept)
                            .collect::<Vec<_>>()
                            .join("&"),
                    ),
                    None => Cow::Borrowed(raw_query),
                };
                if self.special_hit_allowed(rule_index, &judged, subject) {
                    // Already judged above: record the hit directly rather
                    // than through `push_special`, which would repeat the
                    // scope, exemption, and false-positive checks.
                    let target_name = self.compiled.rules[rule_index].target.log_target();
                    self.push_hit(
                        outcome,
                        RuleHit {
                            rule_index,
                            target_name,
                        },
                        Field::Whole,
                    );
                    return;
                }
            }
            if raw_query.contains(';') {
                let retained: Vec<&str> = raw_query
                    .split(['&', ';'])
                    .filter(|pair| !pair.is_empty())
                    .filter(kept)
                    .collect();
                if decode::has_conflicting_duplicate_among(retained.iter().copied()) {
                    self.push_special(
                        outcome,
                        rule_index,
                        &retained.join("&"),
                        subject,
                        Field::Whole,
                    );
                }
            }
        }
    }

    fn scan_method_special(
        &self,
        outcome: &mut ScanOutcome,
        method: &str,
        subject: ScanSubject<'_>,
    ) {
        if let Some(rule_index) = self.specials.method
            && self
                .disallowed_methods
                .iter()
                .any(|configured| configured.eq_ignore_ascii_case(method))
        {
            self.push_special(outcome, rule_index, method, subject, Field::Whole);
        }
    }

    fn scan_method_override_special(
        &self,
        outcome: &mut ScanOutcome,
        headers: &HashMap<String, String>,
        method: &str,
        subject: ScanSubject<'_>,
    ) {
        if let Some(rule_index) = self.specials.method_override
            && let Some(override_method) = headers.get("x-http-method-override")
            && !override_method.eq_ignore_ascii_case(method)
            && self.field_permits(
                &self.compiled.rules[rule_index],
                Field::Header("x-http-method-override"),
            )
        {
            self.push_special(
                outcome,
                rule_index,
                override_method,
                subject,
                Field::Header("x-http-method-override"),
            );
        }
    }

    /// Whether a special rule's hit on `value` survives scoping, exemptions,
    /// and the rule's false-positive filters.
    fn special_hit_allowed(
        &self,
        rule_index: usize,
        value: &str,
        subject: ScanSubject<'_>,
    ) -> bool {
        let rule = &self.compiled.rules[rule_index];
        self.rule_applies(subject, rule_index)
            && !self.exemptions.suppresses_value(value)
            && !rule.suppresses_text(value)
    }

    /// Accept one hit and record the field it came from, classified by
    /// whether the rule is detection-only.
    fn push_hit(&self, outcome: &mut ScanOutcome, hit: RuleHit, field: Field<'_>) {
        let detection_only = self.compiled.rules[hit.rule_index].detection_only;
        outcome.push_classified(hit, detection_only);
        outcome.record_field_of(field, detection_only);
    }

    /// `field` names the request field a special judged, when it judged one
    /// (`x-http-method-override`); URL, body, and method specials pass
    /// `Field::Whole` / `Field::Url`, which carry no field name.
    fn push_special(
        &self,
        outcome: &mut ScanOutcome,
        rule_index: usize,
        value: &str,
        subject: ScanSubject<'_>,
        field: Field<'_>,
    ) {
        let rule = &self.compiled.rules[rule_index];
        if self.special_hit_allowed(rule_index, value, subject) {
            self.push_hit(
                outcome,
                RuleHit {
                    rule_index,
                    target_name: rule.target.log_target(),
                },
                field,
            );
        }
    }

    fn push_if_allowed(
        &self,
        outcome: &mut ScanOutcome,
        rule_ref: &RuleRef,
        value: &str,
        subject: ScanSubject<'_>,
        field: Field<'_>,
    ) {
        let rule = &self.compiled.rules[rule_ref.rule_index];
        let header_name = match field {
            Field::Header(name) | Field::ResponseHeader(name) => Some(name),
            _ => None,
        };
        if rule_ref.matches_header(header_name)
            && self.rule_applies(subject, rule_ref.rule_index)
            && !self.exemptions.suppresses_value(value)
            && !rule.suppresses_text(value)
            && self.field_permits(rule, field)
        {
            self.push_hit(
                outcome,
                RuleHit {
                    rule_index: rule_ref.rule_index,
                    target_name: rule_ref.target_name,
                },
                field,
            );
        }
    }
}

/// A cookie crumb's name: the text before its first `=`, trimmed.
fn cookie_name(crumb: &str) -> &str {
    crumb.split_once('=').map_or(crumb, |(name, _)| name).trim()
}

/// `raw_query` without the pairs whose decoded name is excluded.
fn query_without_excluded_params(raw_query: &str, exclusions: &FieldExclusions) -> String {
    let excluded = |pair: &str| {
        let raw_key = pair.split_once('=').map_or(pair, |(key, _)| key);
        exclusions.excludes_query_param(&normalize::query_component_name(raw_key))
    };
    let mut kept = String::with_capacity(raw_query.len());
    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        // An excluded `&` pair may still carry non-excluded `;` sub-pairs that
        // a `;`-splitting backend reads as parameters of their own (issue
        // #6579); keep those so whole-URL rules still see them.
        // A non-excluded pair is kept whole: under the `&` reading its value
        // runs to the next `&`, `;` sub-pairs included.
        let retained: Cow<'_, str> = if !excluded(pair) {
            Cow::Borrowed(pair)
        } else if pair.contains(';') {
            let subs: Vec<&str> = pair
                .split(';')
                .filter(|sub| !sub.is_empty() && !excluded(sub))
                .collect();
            if subs.is_empty() {
                continue;
            }
            Cow::Owned(subs.join(";"))
        } else {
            continue;
        };
        if !kept.is_empty() {
            kept.push('&');
        }
        kept.push_str(&retained);
    }
    kept
}

/// The URL a whole-URL rule sees once its excluded query parameters are
/// removed, in the same shape `run_cheap_scan` builds the full URL.
fn url_without_excluded_params(
    path: &str,
    query: UrlQuery<'_>,
    exclusions: &FieldExclusions,
) -> String {
    let mut url = String::from(path);
    match query {
        UrlQuery::None => {}
        UrlQuery::Raw(raw_query) => {
            let kept = query_without_excluded_params(raw_query, exclusions);
            if !kept.is_empty() {
                url.push('?');
                url.push_str(&kept);
            }
        }
        UrlQuery::Materialized(params) => {
            let kept: std::collections::HashMap<String, String> = params
                .iter()
                .filter(|(name, _)| !exclusions.excludes_query_param(name))
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect();
            append_materialized_query(&mut url, &kept);
        }
    }
    url
}

fn header_value_target_matches(target: &RuleTarget, header_name: &str) -> bool {
    match target {
        RuleTarget::HeaderValues(None) => true,
        RuleTarget::HeaderValues(Some(names)) => names
            .iter()
            .any(|configured| configured.eq_ignore_ascii_case(header_name)),
        _ => false,
    }
}

const MAX_LUHN_DIGIT_RUN_SCAN: usize = 4096;

fn contains_luhn_candidate(value: &str) -> bool {
    // Maintain a sliding window of the most recent ≤19 digits. The previous
    // implementation cleared the buffer entirely on overflow, which lets an
    // attacker pad a real card number with extra digits and evade response-
    // body leak detection. The behavior below splits into two regimes:
    //
    // * Natural-length runs (the digit run is itself between 13 and 19
    //   digits and never overflows): check Luhn at the run's exact length.
    //   This preserves the original semantics — a 16-digit run with an
    //   invalid checksum still does not falsely match on some 13-digit
    //   substring that happens to checksum.
    // * Overflow runs (longer than 19 digits): the natural-length check
    //   alone cannot see card-length substrings, so before sliding the
    //   window and again at the run's terminating boundary we check every
    //   valid card length (13..=19) anchored at the window's start and
    //   end, catching cards padded on either side.
    let mut digits = [0u8; 20];
    let mut digits_len = 0usize;
    let mut overflowed_run = false;
    let mut run_digits_seen = 0usize;
    let mut run_scan_suppressed = false;
    // ASCII digits and separators (` `, `-`, `.`) are all single bytes < 0x80,
    // which never collide with UTF-8 multi-byte sequences; iterating bytes avoids
    // UTF-8 decoding and the stack `[u8; 20]` eliminates a heap `Vec` per field.
    for &byte in value.as_bytes() {
        if byte.is_ascii_digit() {
            run_digits_seen += 1;
            if run_digits_seen > MAX_LUHN_DIGIT_RUN_SCAN {
                if !run_scan_suppressed && check_run(&digits[..digits_len], overflowed_run) {
                    return true;
                }
                run_scan_suppressed = true;
                continue;
            }
            digits[digits_len] = byte - b'0';
            digits_len += 1;
            if digits_len > 19 {
                if check_card_substrings(&digits[..19]) {
                    return true;
                }
                digits.copy_within(1..20, 0);
                digits_len = 19;
                overflowed_run = true;
            }
        } else if matches!(byte, b' ' | b'-' | b'.') {
            continue;
        } else {
            if !run_scan_suppressed && check_run(&digits[..digits_len], overflowed_run) {
                return true;
            }
            digits_len = 0;
            overflowed_run = false;
            run_digits_seen = 0;
            run_scan_suppressed = false;
        }
    }
    !run_scan_suppressed && check_run(&digits[..digits_len], overflowed_run)
}

fn check_run(digits: &[u8], overflowed: bool) -> bool {
    if overflowed {
        check_card_substrings(digits)
    } else {
        (13..=19).contains(&digits.len()) && luhn_valid(digits)
    }
}

fn check_card_substrings(digits: &[u8]) -> bool {
    if digits.len() < 13 {
        return false;
    }
    let max_len = digits.len().min(19);
    // Check every valid card length anchored at the window's start and end.
    // Combined with the per-digit slide in `contains_luhn_candidate`, this
    // covers each 13..=19 length substring of any long digit run without
    // running luhn_valid over the full N×N substring space.
    for len in 13..=max_len {
        if luhn_valid(&digits[..len]) {
            return true;
        }
        if len < digits.len() && luhn_valid(&digits[digits.len() - len..]) {
            return true;
        }
    }
    false
}

fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for digit in digits.iter().rev() {
        let mut value = u32::from(*digit);
        if double {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum += value;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn append_materialized_query(
    full_url: &mut String,
    query_params: &std::collections::HashMap<String, String>,
) {
    // `query_params` is a `HashMap` with `RandomState`, so its iteration order
    // is non-deterministic across processes. Sort by (key, value) before
    // appending so `full_url`-target rules whose patterns depend on parameter
    // ordering/adjacency produce stable enforce/monitor verdicts regardless of
    // map layout. This is the synthetic-context fallback (raw query absent but
    // parsed params present); the live proxy path uses the verbatim raw query
    // and never reaches here, so the sort's allocation is off the common hot
    // path. HTTP Parameter Pollution is intentionally not detected here: the
    // collapsed map cannot represent duplicate keys, so there is nothing to
    // compare — the raw-query branch owns HPP detection.
    let mut pairs: Vec<(&String, &String)> = query_params.iter().collect();
    pairs.sort_unstable();
    let mut first = true;
    for (key, value) in pairs {
        if first {
            full_url.push('?');
            first = false;
        } else {
            full_url.push('&');
        }
        full_url.push_str(key);
        full_url.push('=');
        full_url.push_str(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luhn_detects_valid_card_candidate() {
        assert!(contains_luhn_candidate("card 4111 1111 1111 1111 leaked"));
        assert!(!contains_luhn_candidate("card 4111 1111 1111 1112 leaked"));
    }

    #[test]
    fn luhn_detects_card_padded_in_long_digit_run() {
        // 4111111111111111 is a known-valid Luhn card. The previous
        // implementation cleared the digit buffer when a run exceeded 19,
        // losing this match entirely. The sliding-window version still
        // surfaces it whether the padding is at the start or end of the run.
        assert!(contains_luhn_candidate("00004111111111111111"));
        assert!(contains_luhn_candidate("41111111111111119999"));
        assert!(contains_luhn_candidate("000041111111111111119999"));
    }

    #[test]
    fn luhn_scan_caps_page_long_digit_runs() {
        let mut long_run = "1".repeat(MAX_LUHN_DIGIT_RUN_SCAN + 128);
        long_run.push_str("4111111111111111");

        // Accepted, documented limitation (see docs/waf.md "Detection limits"):
        // a card embedded after a >MAX_LUHN_DIGIT_RUN_SCAN contiguous-digit
        // prefix is not detected, bounding Luhn work on attacker-supplied
        // page-long digit runs.
        assert!(!contains_luhn_candidate(&long_run));
        assert!(contains_luhn_candidate("x4111111111111111"));
    }

    #[test]
    fn materialized_query_is_deterministic_regardless_of_map_order() {
        // `append_materialized_query` must sort by (key, value) so the
        // synthetic-context `full_url` is stable across HashMap layouts —
        // otherwise `full_url`-target rules that depend on parameter adjacency
        // produce non-deterministic enforce/monitor verdicts.
        let mut params = HashMap::new();
        params.insert("b".to_string(), "2".to_string());
        params.insert("a".to_string(), "1".to_string());
        params.insert("c".to_string(), "3".to_string());

        let mut full_url = String::from("/path");
        append_materialized_query(&mut full_url, &params);
        assert_eq!(full_url, "/path?a=1&b=2&c=3");

        // Duplicate insertion order / rebuild must not change the result.
        let mut other = HashMap::new();
        other.insert("c".to_string(), "3".to_string());
        other.insert("a".to_string(), "1".to_string());
        other.insert("b".to_string(), "2".to_string());
        let mut full_url2 = String::from("/path");
        append_materialized_query(&mut full_url2, &other);
        assert_eq!(full_url, full_url2);
    }
}
