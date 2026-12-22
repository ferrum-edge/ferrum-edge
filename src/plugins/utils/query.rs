//! Ordered, duplicate-aware query-string helpers.
//!
//! Backend-visible query identity must not round-trip through the single-value
//! [`std::collections::HashMap`] used for plugin `query_params`. This module
//! parses a raw query into an ordered pair list, applies
//! `request_transformer` mutations with defined duplicate-key semantics, and
//! serializes an exact outbound query string while preserving unmodified
//! encodings byte-for-byte.

use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use std::collections::{HashMap, HashSet};

/// Characters that must be percent-encoded in query names/values we author.
/// Unreserved characters (RFC 3986) stay literal; space becomes `%20` (never
/// `+`) so authored pairs do not introduce form-urlencoded plus ambiguity.
const QUERY_COMPONENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// Decode one query name or value for WAF HPP comparison.
///
/// `application/x-www-form-urlencoded` treats literal `+` as space, but `%2B`
/// is an unambiguous encoded plus. Normalize only raw `+` before percent-
/// decoding so `%2B` stays literal plus.
fn decode_form_urlencoded_component_for_hpp(raw: &str) -> String {
    let normalized;
    let component = if raw.as_bytes().contains(&b'+') {
        normalized = raw.replace('+', " ");
        normalized.as_str()
    } else {
        raw
    };
    percent_decode_str(component)
        .decode_utf8_lossy()
        .into_owned()
}

/// Whether one decoded query name appears with conflicting decoded values
/// among pre-split, still-encoded pairs, so a caller can drop excluded pairs
/// under each separator convention.
///
/// The WAF parameter-pollution rule deliberately keeps this narrower
/// predicate: it reports the concrete first/last-value differential, while an
/// identical repeated value does not trigger that rule. It judges both
/// separator conventions, `&` only and `&` plus `;` for backends that also
/// split on `;` (issue #6579): `tenant=admin&x=;tenant=victim` has one
/// `tenant` under the first and two conflicting ones under the second.
/// Security-sensitive routing and delegated policy must use [`CanonicalQuery`]
/// instead, because they also fail closed on identical duplicates, encoded
/// aliases, literal plus, and invalid encodings.
pub fn has_conflicting_duplicate_among<'a>(pairs: impl IntoIterator<Item = &'a str>) -> bool {
    let mut seen: HashMap<String, String> = HashMap::new();
    for pair in pairs {
        if pair.is_empty() {
            continue;
        }
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode_form_urlencoded_component_for_hpp(raw_key);
        let value = decode_form_urlencoded_component_for_hpp(raw_value);
        match seen.get(&key) {
            Some(previous) if previous != &value => return true,
            Some(_) => {}
            None => {
                seen.insert(key, value);
            }
        }
    }
    false
}

/// A reason the client's query cannot be reduced to one unambiguous decoded
/// name→value view that Ferrum policy and the backend are guaranteed to read
/// identically.
///
/// Every variant is a fixed-cardinality classification. Reason strings never
/// echo query bytes, which are attacker-controlled and may carry credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum QueryAmbiguity {
    /// A literal `+` in a name or value. RFC 3986 reads `+` as a plus sign,
    /// while the `application/x-www-form-urlencoded` decoders most application
    /// frameworks apply read it as a space. Ferrum forwards the byte
    /// unchanged, so a policy decision made on either reading can differ from
    /// what the backend executes (advisory `GHSA-gr4p-3qw3-87r5`).
    LiteralPlus,
    /// A `%` that does not begin a complete `%HH` triplet. Decoders disagree
    /// on whether to pass it through, drop it, or reject the request.
    MalformedPercentEncoding,
    /// A percent-decoded name that is not valid UTF-8.
    NonUtf8Name,
    /// A percent-decoded value that is not valid UTF-8.
    NonUtf8Value,
    /// The same decoded name occurs more than once — through repetition, a
    /// percent-encoded alias (`a` vs `%61`), or a bare/valued pair of the same
    /// name. Backends variously take the first value, the last value, all
    /// values, or reject, so no single value is the one the backend executes
    /// (advisory `GHSA-j2j6-f9c7-hh85`).
    DuplicateName,
    /// An unencoded `;` in a name or value. Ferrum separates pairs only on
    /// `&`, but HTML 4's recommendation, Rack before 3.0, Go before 1.17, and
    /// Python before 3.9.2 also split on `;`, so `?a=1;tenant=admin` is one
    /// parameter to Ferrum and two to such a backend. This is the query
    /// counterpart of the `;` path-parameter differential
    /// (`GHSA-fcqw-793q-wg5x`, `GHSA-5mrg-vq2h-6j3w`); `%3B` is an
    /// unambiguous literal semicolon.
    SemicolonSeparator,
}

impl QueryAmbiguity {
    /// Stable, fixed-cardinality reason token for logs, metadata, and
    /// policy-visible input. Safe to emit: it never contains request bytes.
    pub fn reason(self) -> &'static str {
        match self {
            Self::LiteralPlus => "literal_plus",
            Self::MalformedPercentEncoding => "malformed_percent_encoding",
            Self::NonUtf8Name => "non_utf8_name",
            Self::NonUtf8Value => "non_utf8_value",
            Self::DuplicateName => "duplicate_name",
            Self::SemicolonSeparator => "semicolon_separator",
        }
    }
}

/// One canonical query parameter, decoded exactly once from the bytes Ferrum
/// forwards to the backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalQueryParam {
    /// Percent-decoded name. Lossy only when the pair was flagged
    /// [`QueryAmbiguity::NonUtf8Name`].
    pub name: String,
    /// Percent-decoded value. Empty for a bare parameter. Lossy only when the
    /// pair was flagged [`QueryAmbiguity::NonUtf8Value`].
    pub value: String,
    /// `true` for `?flag` (no `=`), `false` for `?flag=` (explicit empty
    /// value). Both decode to an empty `value`; this bit is what keeps the two
    /// distinguishable in a lossless representation.
    pub bare: bool,
    /// Decoded names of this pair's `;`-separated sub-pairs, split on the
    /// still-encoded bytes (issue #6579; see [`semicolon_sub_pair_names`]),
    /// plus each sub-pair's raw spelling when it differs from every decoding.
    /// Empty unless the pair carries an unencoded `;`. A backend that also
    /// splits on `;` reads each of these as a parameter of its own, so
    /// credential redaction must consult them; a `%3B` is content and never
    /// produces an entry.
    pub semicolon_sub_names: Vec<String>,
    /// The name under form decoding (`+` as space), when the raw name has a
    /// `+` and that reading differs from [`Self::name`]. A form-decoding
    /// backend reads the parameter under this name, so redaction consults it.
    pub form_name: Option<String>,
    /// The still-encoded name, when it differs from [`Self::name`] and
    /// [`Self::form_name`] (for example `workspace%2Dslot`). Authentication
    /// matches a configured name against the raw spelling as well as the
    /// decodings ([`query_name_matches`]), so credential redaction consults it
    /// (GHSA-c259-vchc-3vgr). Comparison only: policy payloads serialize
    /// [`Self::name`], never this field.
    pub raw_name: Option<String>,
}

/// Ordered, occurrence-complete, explicitly ambiguity-classified view of a
/// request query.
///
/// Valid UTF-8 components are decoded exactly once. A component that decodes to
/// non-UTF-8 is represented with replacement characters and explicitly marked
/// `non_utf8_name` / `non_utf8_value`; consumers must not mistake that decoded
/// value for an exact byte representation.
///
/// # The forwarding-parity contract
///
/// [`canonical_query_for_policy`] builds this from
/// [`crate::proxy::effective_backend_query_string`] — the backend-bound query
/// representation in the request context at the consumer's hook. That includes
/// authentication-owned strips and any query transform that has already run,
/// rather than a separate parse of the lossy shared map. A deliberately later
/// transformer may still replace the query in its own ordered phase; consumers
/// that run after it observe the replacement.
///
/// # Ambiguity is recorded, never silently resolved
///
/// Parsing is infallible so a consumer can always obtain the lossless pair
/// list. Whatever could make Ferrum and the backend disagree is recorded in
/// [`Self::ambiguities`]; fail-closed consumers check
/// [`Self::first_ambiguity`] and reject before acting, and consumers that
/// delegate the decision hand the pairs and the ambiguity list to the policy
/// engine. Nothing here picks a first/last/all-value convention on the
/// operator's behalf.
///
/// # Bounds and ordering
///
/// Wire order is preserved. Work is linear in the query length, and the pair
/// count is already bounded upstream by `FERRUM_MAX_QUERY_PARAMS` on every
/// frontend protocol (`count_query_params`), so no additional cap is imposed
/// here. Do not cache this on the request context: the effective backend query
/// changes when `request_transformer` publishes an outbound query or an
/// authentication plugin marks a credential for stripping, and a stale
/// canonical view would reintroduce exactly the policy/forwarding differential
/// this type exists to close.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CanonicalQuery {
    params: Vec<CanonicalQueryParam>,
    ambiguities: Vec<QueryAmbiguity>,
}

impl CanonicalQuery {
    /// Decode an effective backend-visible query string into the canonical
    /// view. Never panics and never fails; see the type docs.
    pub fn parse(effective_query: &str) -> Self {
        if effective_query.is_empty() {
            return Self::default();
        }
        // Ordered, deduplicated: at most one entry per variant, in the order
        // first encountered, so `first_ambiguity` is deterministic.
        fn record(into: &mut Vec<QueryAmbiguity>, ambiguity: QueryAmbiguity) {
            if !into.contains(&ambiguity) {
                into.push(ambiguity);
            }
        }

        let mut params: Vec<CanonicalQueryParam> = Vec::new();
        let mut ambiguities: Vec<QueryAmbiguity> = Vec::new();

        for pair in effective_query.split('&') {
            // Empty `&` segments are separators, not parameters — the same
            // rule `count_query_params` applies, so H1/H2/H3 agree.
            if pair.is_empty() {
                continue;
            }
            let (raw_name, raw_value, bare) = match pair.split_once('=') {
                Some((name, value)) => (name, value, false),
                None => (pair, "", true),
            };
            if raw_name.contains('+') || raw_value.contains('+') {
                record(&mut ambiguities, QueryAmbiguity::LiteralPlus);
            }
            if raw_name.contains(';') || raw_value.contains(';') {
                record(&mut ambiguities, QueryAmbiguity::SemicolonSeparator);
            }
            if !has_valid_percent_triplets(raw_name) || !has_valid_percent_triplets(raw_value) {
                record(&mut ambiguities, QueryAmbiguity::MalformedPercentEncoding);
            }
            let name = match percent_decode_str(raw_name).decode_utf8() {
                Ok(name) => name.into_owned(),
                Err(_) => {
                    record(&mut ambiguities, QueryAmbiguity::NonUtf8Name);
                    percent_decode_str(raw_name)
                        .decode_utf8_lossy()
                        .into_owned()
                }
            };
            let value = match percent_decode_str(raw_value).decode_utf8() {
                Ok(value) => value.into_owned(),
                Err(_) => {
                    record(&mut ambiguities, QueryAmbiguity::NonUtf8Value);
                    percent_decode_str(raw_value)
                        .decode_utf8_lossy()
                        .into_owned()
                }
            };
            let semicolon_sub_names = semicolon_sub_pair_names_with_raw(pair);
            let form_name = if raw_name.contains('+') {
                query_name_decodings(raw_name).into_iter().nth(1)
            } else {
                None
            };
            let raw_name = (raw_name != name && form_name.as_deref() != Some(raw_name))
                .then(|| raw_name.to_string());
            params.push(CanonicalQueryParam {
                name,
                value,
                bare,
                semicolon_sub_names,
                form_name,
                raw_name,
            });
        }

        // Duplicate detection runs on decoded names, so `a=1&%61=2` is one
        // duplicate rather than two distinct parameters.
        let has_duplicate = {
            let mut seen: HashSet<&str> = HashSet::with_capacity(params.len());
            params.iter().any(|param| !seen.insert(param.name.as_str()))
        };
        if has_duplicate {
            record(&mut ambiguities, QueryAmbiguity::DuplicateName);
        }

        Self {
            params,
            ambiguities,
        }
    }

    /// Ordered, deduplicated ambiguity classifications for this query. Empty
    /// means the decoded view is the one the backend must also see.
    pub fn ambiguities(&self) -> &[QueryAmbiguity] {
        &self.ambiguities
    }

    /// First recorded ambiguity, in the order encountered. Fail-closed
    /// consumers reject on `Some(_)`.
    pub fn first_ambiguity(&self) -> Option<QueryAmbiguity> {
        self.ambiguities.first().copied()
    }

    /// Whether this query can be reduced to one decoded view both Ferrum and
    /// the backend are guaranteed to read the same way.
    pub fn is_unambiguous(&self) -> bool {
        self.ambiguities.is_empty()
    }

    /// Ordered pairs, exactly as they appear in the forwarded query.
    pub fn params(&self) -> &[CanonicalQueryParam] {
        &self.params
    }

    pub fn is_empty(&self) -> bool {
        self.params.is_empty()
    }

    pub fn len(&self) -> usize {
        self.params.len()
    }

    /// Look up a decoded parameter value.
    ///
    /// Returns the first occurrence. On an unambiguous query there is at most
    /// one occurrence, so "first" is not a convention choice — callers that
    /// could act on a duplicated name must reject via [`Self::first_ambiguity`]
    /// before consulting this. The scan is linear over a query-count-bounded
    /// slice, which beats allocating a map for the handful of predicates a
    /// route rule declares.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|param| param.name == name)
            .map(|param| param.value.as_str())
    }
}

/// Build the canonical policy view from the request's current backend-bound
/// query representation.
///
/// This is the single entry point every security-sensitive query consumer must
/// use — OPA authorization input, `mesh_route_dispatch` predicates, and
/// `serverless_function` delegated-policy payloads. Reading
/// `ctx.query_params` instead reintroduces the collapse and the literal-plus
/// differential both advisories describe, and reading `raw_query_string()`
/// instead ignores transformer mutations and credential strips that change
/// what the backend actually receives.
pub fn canonical_query_for_policy(ctx: &crate::plugins::RequestContext) -> CanonicalQuery {
    CanonicalQuery::parse(&crate::proxy::effective_backend_query_string(ctx))
}

/// A raw query name under RFC 3986 percent-decoding and, when it holds a raw
/// `+`, under form decoding too (`+` converted to space before
/// percent-decoding, so `%2B` stays a literal plus). Ferrum and the backend
/// may read a name either way, so credential stripping, redaction, and
/// endpoint-parameter protection compare every decoding (issue #6579).
pub fn query_name_decodings(raw: &str) -> Vec<String> {
    let rfc = percent_decode_str(raw).decode_utf8_lossy().into_owned();
    if !raw.contains('+') {
        return vec![rfc];
    }
    let form = percent_decode_str(&raw.replace('+', " "))
        .decode_utf8_lossy()
        .into_owned();
    if form == rfc {
        vec![rfc]
    } else {
        vec![rfc, form]
    }
}

/// Decoded names of a still-encoded `&`-separated pair's `;`-separated
/// sub-pairs (issue #6579), or nothing when the pair carries no raw `;`.
///
/// The split happens on the encoded bytes, so a `%3B` is content and never
/// creates a sub-pair, and each name is decoded only afterwards. A name is
/// reported under RFC 3986 percent-decoding and, when it holds a raw `+`,
/// under form decoding too (`+` as space, converted before percent-decoding
/// so `%2B` stays a literal plus), because the backend that splits on `;`
/// may be a form decoder.
pub fn semicolon_sub_pair_names(segment: &str) -> Vec<String> {
    if !segment.contains(';') {
        return Vec::new();
    }
    segment
        .split(';')
        .flat_map(|sub_pair| {
            query_name_decodings(sub_pair.split_once('=').map_or(sub_pair, |(name, _)| name))
        })
        .collect()
}

/// [`semicolon_sub_pair_names`] plus each sub-pair's raw spelling when it
/// differs from that sub-pair's own decodings, in one linear pass.
///
/// Authentication matches a configured name against a sub-pair's raw spelling
/// as well as its decodings (`query_has_semicolon_credential_alias`), so
/// policy redaction must consult the same set (GHSA-c259-vchc-3vgr). A name
/// with neither `%` nor `+` decodes to itself and is reported once without
/// decoding. Entries are not deduplicated across sub-pairs; consumers only
/// test membership.
pub fn semicolon_sub_pair_names_with_raw(segment: &str) -> Vec<String> {
    if !segment.contains(';') {
        return Vec::new();
    }
    let mut names = Vec::new();
    for sub_pair in segment.split(';') {
        let raw_name = sub_pair.split_once('=').map_or(sub_pair, |(name, _)| name);
        if !raw_name.contains('%') && !raw_name.contains('+') {
            names.push(raw_name.to_string());
            continue;
        }
        let decodings = query_name_decodings(raw_name);
        let raw_differs = decodings.iter().all(|decoded| decoded != raw_name);
        names.extend(decodings);
        if raw_differs {
            names.push(raw_name.to_string());
        }
    }
    names
}

/// Whether a still-encoded `&`-separated query pair carries a parameter in
/// `names` once a backend also splits it on `;` (issue #6579).
///
/// `carrier=;api_key=secret` is one `carrier` pair to Ferrum but also an
/// `api_key` parameter to a `;`-splitting backend, so credential stripping must
/// drop the whole `&` segment. Each `;` sub-pair matches by its raw name or by
/// any decoding [`semicolon_sub_pair_names`] reports, the same raw-or-decoded
/// contract as [`crate::proxy::query_string_after_plugin_strips`]. A segment
/// without `;` never matches here; callers check the pair's own name
/// separately.
pub fn semicolon_sub_pair_names_any(segment: &str, names: &HashSet<&str>) -> bool {
    segment.contains(';')
        && segment.split(';').any(|sub_pair| {
            query_name_matches_any(
                sub_pair.split_once('=').map_or(sub_pair, |(name, _)| name),
                names,
            )
        })
}

/// The one query-name equivalence every credential consumer shares with the
/// outbound strip ([`crate::proxy::query_string_after_plugin_strips`]): a
/// still-encoded name reads as `name` by its raw spelling, its RFC 3986
/// percent-decoding, or (with a raw `+`) its form decoding
/// (GHSA-c259-vchc-3vgr). A name with neither `%` nor `+` decodes to itself
/// under both readings, so only the raw comparison runs. The decodings are
/// compared byte by byte as they are produced, so nothing is allocated unless
/// `name` itself holds U+FFFD (the only case where a lossy decoding of invalid
/// UTF-8 could equal it).
pub fn query_name_matches(raw_name: &str, name: &str) -> bool {
    if raw_name == name {
        return true;
    }
    let has_plus = raw_name.contains('+');
    if !has_plus && !raw_name.contains('%') {
        return false;
    }
    if name.contains(char::REPLACEMENT_CHARACTER) {
        return query_name_decodings(raw_name)
            .iter()
            .any(|decoded| decoded == name);
    }
    decoded_query_name_equals(raw_name, name, false)
        || (has_plus && decoded_query_name_equals(raw_name, name, true))
}

/// Whether `raw`, percent-decoded (and with `form`, with each raw `+` read as
/// a space first, so `%2B` stays a literal plus), is exactly the bytes of
/// `name`. A `%` not followed by two hex digits stays literal, as in
/// [`percent_decode_str`]. Because `name` is valid UTF-8, equal bytes mean
/// the lossy decoding equals `name`; any invalid UTF-8 the decoding produced
/// would make the bytes differ.
fn decoded_query_name_equals(raw: &str, name: &str, form: bool) -> bool {
    fn hex(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    let raw = raw.as_bytes();
    let mut expected = name.as_bytes().iter();
    let mut index = 0;
    while index < raw.len() {
        let byte = match raw[index] {
            b'%' => match (
                raw.get(index + 1).copied().and_then(hex),
                raw.get(index + 2).copied().and_then(hex),
            ) {
                (Some(high), Some(low)) => {
                    index += 2;
                    (high << 4) | low
                }
                _ => b'%',
            },
            b'+' if form => b' ',
            other => other,
        };
        if expected.next() != Some(&byte) {
            return false;
        }
        index += 1;
    }
    expected.next().is_none()
}

/// [`query_name_matches`] against a set of names.
pub fn query_name_matches_any(raw_name: &str, names: &HashSet<&str>) -> bool {
    names.contains(raw_name)
        || ((raw_name.contains('%') || raw_name.contains('+'))
            && query_name_decodings(raw_name)
                .iter()
                .any(|decoded| names.contains(decoded.as_str())))
}

/// Whether a still-encoded `&`-separated query pair is an occurrence of a
/// name in `names`: by its own name ([`query_name_matches_any`]) or by any
/// `;` sub-pair ([`semicolon_sub_pair_names_any`]). This is exactly the set
/// of pairs the outbound credential strip removes, so any consumer that must
/// agree with that strip (policy redaction, templates, mirror provenance)
/// uses this predicate.
pub fn query_pair_names_any(pair: &str, names: &HashSet<&str>) -> bool {
    let raw_name = pair.split_once('=').map_or(pair, |(name, _)| name);
    query_name_matches_any(raw_name, names) || semicolon_sub_pair_names_any(pair, names)
}

/// Whether `raw_query` carries `name` as a `;`-separated sub-parameter that
/// Ferrum's `&`-only parser does not see as that name (issue #6579 shape):
/// `carrier=;api_key=k`, or `api_key;x=1` whose Ferrum name is `api_key;x`.
///
/// Every authentication plugin with a query credential location applies this
/// one contract (GHSA-c259-vchc-3vgr): extraction refuses such a request as an
/// invalid credential format, and the pre-authentication discovery hook marks
/// the name for policy redaction and, when the plugin hides credentials, for
/// removal from the forwarded query.
///
/// A sub-pair name matches by its raw spelling or by any decoding
/// [`query_name_decodings`] reports, the same raw-or-decoded contract the
/// outbound strip uses. The leading sub-pair of a segment is the segment's own
/// parameter, already represented in the decoded map, unless the segment's
/// NAME itself holds the `;`. Allocation-free unless the query contains a raw
/// `;`.
pub fn query_has_semicolon_credential_alias(raw_query: Option<&str>, name: &str) -> bool {
    let Some(raw_query) = raw_query else {
        return false;
    };
    if !raw_query.contains(';') {
        return false;
    }
    raw_query.split('&').any(|segment| {
        if !segment.contains(';') {
            return false;
        }
        let ferrum_name = segment
            .split_once('=')
            .map_or(segment, |(pair_name, _)| pair_name);
        let skip_leading = usize::from(!ferrum_name.contains(';'));
        segment.split(';').skip(skip_leading).any(|sub_pair| {
            let sub_name = sub_pair
                .split_once('=')
                .map_or(sub_pair, |(sub_name, _)| sub_name);
            query_name_matches(sub_name, name)
        })
    })
}

/// Whether `raw_query` carries `name` in more than one `&`-separated pair
/// (`api_key=a&api_key=b`).
///
/// Ferrum's decoded query map keeps the LAST occurrence, while many backends
/// read the FIRST, so a repeated credential parameter would let the gateway
/// authenticate one value while the backend reads another. Each pair matches
/// by its raw name or by any decoding [`query_name_decodings`] reports (the
/// [`query_name_matches`] contract the outbound strip uses), so
/// `api_key=a&api%5Fkey=b` is a repeat too. Any second occurrence counts,
/// including a valueless `?api_key` and a value identical to the first.
/// Allocation-free unless `name` itself contains `U+FFFD`.
pub fn query_has_repeated_credential_param(raw_query: Option<&str>, name: &str) -> bool {
    let Some(raw_query) = raw_query else {
        return false;
    };
    let mut seen = false;
    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let raw_name = pair
            .split_once('=')
            .map_or(pair, |(pair_name, _)| pair_name);
        if query_name_matches(raw_name, name) {
            if seen {
                return true;
            }
            seen = true;
        }
    }
    false
}

/// Whether a configured query credential location is ambiguous in
/// `raw_query`: its name rides behind a `;` sub-parameter
/// ([`query_has_semicolon_credential_alias`]) or occurs in more than one `&`
/// pair ([`query_has_repeated_credential_param`]). Either way Ferrum and the
/// backend can read different values as the credential, so every
/// authentication plugin refuses such a request instead of choosing one.
pub fn query_credential_param_is_ambiguous(raw_query: Option<&str>, name: &str) -> bool {
    query_has_semicolon_credential_alias(raw_query, name)
        || query_has_repeated_credential_param(raw_query, name)
}

/// Whether every `%` in `value` begins a complete `%HH` triplet.
pub fn has_valid_percent_triplets(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            if idx + 2 >= bytes.len()
                || !bytes[idx + 1].is_ascii_hexdigit()
                || !bytes[idx + 2].is_ascii_hexdigit()
            {
                return false;
            }
            idx += 3;
        } else {
            idx += 1;
        }
    }
    true
}

/// One query pair, retaining wire encoding for names/values that were not
/// rewritten by a transform rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryPair {
    /// Encoded name as it should appear on the wire.
    pub raw_name: String,
    /// Percent-decoded name used for rule matching (lossy UTF-8).
    pub decoded_name: String,
    /// `None` preserves a key-without-equals flag (`?flag`). `Some("")` is an
    /// explicit empty value (`?flag=`).
    pub raw_value: Option<String>,
    /// Percent-decoded value used for map materialization (lossy UTF-8).
    pub decoded_value: String,
}

impl QueryPair {
    fn from_raw_segment(pair: &str) -> Self {
        match pair.split_once('=') {
            Some((raw_name, raw_value)) => Self {
                decoded_name: percent_decode_str(raw_name)
                    .decode_utf8_lossy()
                    .into_owned(),
                decoded_value: percent_decode_str(raw_value)
                    .decode_utf8_lossy()
                    .into_owned(),
                raw_name: raw_name.to_string(),
                raw_value: Some(raw_value.to_string()),
            },
            None => Self {
                decoded_name: percent_decode_str(pair).decode_utf8_lossy().into_owned(),
                decoded_value: String::new(),
                raw_name: pair.to_string(),
                raw_value: None,
            },
        }
    }

    fn authored(name: &str, value: &str) -> Self {
        Self {
            raw_name: encode_query_component(name),
            decoded_name: name.to_string(),
            raw_value: Some(encode_query_component(value)),
            decoded_value: value.to_string(),
        }
    }

    /// Whether this pair is named `name` under any decoding a backend may apply
    /// ([`query_name_matches`]).
    fn is_named(&self, name: &str) -> bool {
        self.decoded_name == name || query_name_matches(&self.raw_name, name)
    }

    /// Whether a backend that also splits on `;` finds `name` inside this pair
    /// beyond the pair's own name: `a=1;name=2`, `name=1;name=2`, `name;a=1`.
    fn hides_after_semicolon(&self, name: &str) -> bool {
        let value_hides = |value: &str| {
            value.split(';').skip(1).any(|sub_pair| {
                query_name_matches(
                    sub_pair.split_once('=').map_or(sub_pair, |(name, _)| name),
                    name,
                )
            })
        };
        // `name;a=1` has a raw `;` in the name, which `&`-only parsing keeps.
        (self.raw_name.contains(';')
            && self
                .raw_name
                .split(';')
                .any(|sub_name| query_name_matches(sub_name, name)))
            || self.raw_value.as_deref().is_some_and(value_hides)
    }

    fn write_to(&self, out: &mut String) {
        out.push_str(&self.raw_name);
        if let Some(ref value) = self.raw_value {
            out.push('=');
            out.push_str(value);
        }
    }
}

/// Ordered, duplicate-aware query representation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrderedQuery {
    pairs: Vec<QueryPair>,
}

impl OrderedQuery {
    pub fn new() -> Self {
        Self { pairs: Vec::new() }
    }

    /// Parse a raw query string. Empty `&` segments are skipped (they are not
    /// parameters). Invalid percent-encoding is retained on the wire form and
    /// decoded lossily for matching — never panics.
    pub fn parse(raw_query: &str) -> Self {
        if raw_query.is_empty() {
            return Self::new();
        }
        let mut pairs = Vec::new();
        for pair in raw_query.split('&') {
            if pair.is_empty() {
                continue;
            }
            pairs.push(QueryPair::from_raw_segment(pair));
        }
        Self { pairs }
    }

    /// Build from a already-materialized single-value map (synthetic / test
    /// contexts with no retained raw query). Order follows the map iterator.
    pub fn from_map(map: &HashMap<String, String>) -> Self {
        let mut pairs = Vec::with_capacity(map.len());
        for (name, value) in map {
            pairs.push(QueryPair::authored(name, value));
        }
        Self { pairs }
    }

    pub fn contains_decoded_name(&self, name: &str) -> bool {
        self.pairs.iter().any(|pair| pair.decoded_name == name)
    }

    /// Serialize to a query string. Unmodified pairs keep their original
    /// encoding; authored pairs use RFC 3986 percent-encoding (`%20`, never `+`).
    pub fn serialize(&self) -> String {
        if self.pairs.is_empty() {
            return String::new();
        }
        let mut out = String::new();
        for (idx, pair) in self.pairs.iter().enumerate() {
            if idx > 0 {
                out.push('&');
            }
            pair.write_to(&mut out);
        }
        out
    }

    /// Collapse to the plugin-visible single-value map (last occurrence wins),
    /// matching [`crate::plugins::RequestContext::materialize_query_params`].
    pub fn to_single_value_map(&self) -> HashMap<String, String> {
        let mut map = HashMap::with_capacity(self.pairs.len());
        for pair in &self.pairs {
            map.insert(pair.decoded_name.clone(), pair.decoded_value.clone());
        }
        map
    }

    /// `add`: append `name=value` only when no existing pair has that decoded
    /// name. Duplicate existing names are left untouched.
    pub fn add(&mut self, name: &str, value: &str) -> bool {
        if self.contains_decoded_name(name) {
            return false;
        }
        self.pairs.push(QueryPair::authored(name, value));
        true
    }

    /// Drop every pair in which a backend that also splits on `;` would find
    /// `name` although the pair does not carry it as its own name and value
    /// (`a=1;name=2`). The whole `&` segment goes, as in
    /// [`Self::remove_matching_names`]; a `%3B` is content and never splits.
    pub fn remove_semicolon_hidden(&mut self, name: &str) -> bool {
        let before = self.pairs.len();
        self.pairs.retain(|pair| !pair.hides_after_semicolon(name));
        self.pairs.len() != before
    }

    /// `update`: replace the value of every pair whose decoded name matches.
    /// If none match, append one authored pair (HashMap `insert` create).
    /// Always writes an `=` form (including empty values). Pairs that hide
    /// `name` behind a `;` are dropped.
    pub fn update(&mut self, name: &str, value: &str) -> bool {
        let encoded_value = encode_query_component(value);
        let mut found = false;
        for pair in &mut self.pairs {
            if pair.is_named(name) {
                if pair.decoded_name != name {
                    pair.raw_name = encode_query_component(name);
                    pair.decoded_name = name.to_string();
                }
                pair.raw_value = Some(encoded_value.clone());
                pair.decoded_value = value.to_string();
                found = true;
            }
        }
        self.remove_semicolon_hidden(name);
        if found {
            return true;
        }
        self.pairs.push(QueryPair::authored(name, value));
        true
    }

    /// `remove`: drop every pair whose decoded name matches or that hides
    /// `name` behind a `;`.
    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.pairs.len();
        self.pairs
            .retain(|pair| !pair.is_named(name) && !pair.hides_after_semicolon(name));
        self.pairs.len() != before
    }

    /// Drop every pair whose raw or decoded name is in `names`.
    ///
    /// Used to remove authentication-owned credential pairs before ordered
    /// query mutations so a later rename/update/add cannot relocate or
    /// re-encode an authenticated secret onto the outbound query. Matches the
    /// same raw-or-decoded name contract as
    /// [`crate::proxy::query_string_after_plugin_strips`].
    pub fn remove_matching_names(&mut self, names: &HashSet<&str>) -> bool {
        if names.is_empty() {
            return false;
        }
        let before = self.pairs.len();
        self.pairs.retain(|pair| {
            if names.contains(pair.decoded_name.as_str())
                || query_name_matches_any(&pair.raw_name, names)
            {
                return false;
            }
            // A credential smuggled behind a `;` (`carrier=;api_key=secret`)
            // is still a parameter to a `;`-splitting backend (issue #6579).
            let has_semicolon = pair.raw_name.contains(';')
                || pair
                    .raw_value
                    .as_deref()
                    .is_some_and(|value| value.contains(';'));
            if !has_semicolon {
                return true;
            }
            let mut segment = String::new();
            pair.write_to(&mut segment);
            !semicolon_sub_pair_names_any(&segment, names)
        });
        self.pairs.len() != before
    }

    /// `rename`: rename every matching pair to `new_name`, preserving each
    /// pair's value encoding and key-without-equals shape. Existing pairs
    /// already named `new_name` are left in place (duplicates of `new_name`
    /// may result). No-op when `name` is absent. Callers drop pairs that hide
    /// `name` behind a `;` first ([`Self::remove_semicolon_hidden`]).
    pub fn rename(&mut self, name: &str, new_name: &str) -> bool {
        if name == new_name {
            return false;
        }
        let encoded_new = encode_query_component(new_name);
        let mut changed = false;
        for pair in &mut self.pairs {
            if pair.is_named(name) {
                pair.raw_name = encoded_new.clone();
                pair.decoded_name = new_name.to_string();
                changed = true;
            }
        }
        changed
    }
}

/// Percent-encode a query component we author. Never panics.
pub fn encode_query_component(input: &str) -> String {
    utf8_percent_encode(input, QUERY_COMPONENT_ENCODE_SET).to_string()
}
