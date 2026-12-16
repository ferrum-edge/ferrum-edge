use std::collections::HashMap;

use http::header::HeaderName;
use serde_json::{Map, Value};

use crate::plugins::RequestContext;

use super::auth_attempt::AuthenticationAttempt;
use super::claim_resolver::{parse_claim_path_value, resolve_claim_path};

/// Keep direct plugin configuration on the same bounded surface as Istio
/// `outputClaimToHeaders` translation.
pub const MAX_OUTPUT_CLAIM_HEADERS: usize = 16;
pub const MAX_OUTPUT_CLAIM_HEADER_NAME_LEN: usize = 128;
pub const MAX_OUTPUT_CLAIM_PATH_LEN: usize = 256;
pub const MAX_OUTPUT_CLAIM_VALUE_LEN: usize = 8 * 1024;

#[derive(Clone, Debug)]
pub struct ClaimHeaderMapping {
    pub claim_path: String,
    pub metadata_key: String,
    /// Normalized (lowercase) request-header name this mapping owns. Retained
    /// alongside `metadata_key` so the request path never has to strip the
    /// metadata prefix to learn which destination is gateway-owned.
    pub destination_header: String,
}

/// The complete set of request-header destinations one plugin instance owns
/// through `claim_headers`, including every provider override.
///
/// `claim_headers` destinations are **gateway-owned**: after a successful
/// authentication the gateway is the only party allowed to assert them. The set
/// is precomputed at plugin construction so the request path performs no
/// configuration walk and no per-request name normalization.
#[derive(Clone, Debug, Default)]
pub struct ClaimHeaderDestinations {
    /// Deduplicated, sorted owned destinations as
    /// `(pending-claim metadata key, lowercase destination header name)`. The
    /// metadata key is precomputed so the request path can look a destination's
    /// staged value up directly, with no per-request formatting.
    entries: Vec<(String, String)>,
    /// Per entry, the destination as a CGI-style backend reads it (`_` folded
    /// to `-`). The once-per-request sanitization marker is keyed on this, so
    /// instances owning `x-tenant-id` and `x_tenant_id` claim one destination.
    sanitization_keys: Vec<String>,
}

impl ClaimHeaderDestinations {
    /// Union every destination reachable from one plugin instance. Callers pass
    /// the plugin-level mappings plus each provider's override mappings, so a
    /// provider that only overrides some destinations still contributes to the
    /// owned set and cannot leave a stale client value behind.
    pub fn from_mapping_groups<'a, I>(mapping_groups: I) -> Self
    where
        I: IntoIterator<Item = &'a [ClaimHeaderMapping]>,
    {
        let mut entries: Vec<(String, String)> = mapping_groups
            .into_iter()
            .flatten()
            .map(|mapping| {
                (
                    mapping.metadata_key.clone(),
                    mapping.destination_header.clone(),
                )
            })
            .collect();
        entries.sort_unstable();
        entries.dedup();
        let sanitization_keys = entries
            .iter()
            .map(|(_, destination)| backend_equivalence_key(destination))
            .collect();
        Self {
            entries,
            sanitization_keys,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Lowercase destination header names this instance owns.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|(_, name)| name.as_str())
    }

    /// Owned destinations as `(metadata key, destination header name)` pairs.
    fn entries(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .iter()
            .map(|(key, name)| (key.as_str(), name.as_str()))
    }
}

pub fn parse_claim_headers(
    config: &Map<String, Value>,
    field: &str,
    plugin: &str,
    metadata_prefix: &str,
) -> Result<Vec<ClaimHeaderMapping>, String> {
    let Some(value) = config.get(field) else {
        return Ok(Vec::new());
    };
    // Name only the JSON type: a mis-shaped value may carry operator secrets
    // and this message reaches admin responses and logs.
    let object = value.as_object().ok_or_else(|| {
        format!("{plugin}: `{field}` must be an object of claim path to header name")
    })?;
    // The object form shares the list form's bounded surface (issue #6620):
    // one validated token may fan a claim out to every destination.
    if object.len() > MAX_OUTPUT_CLAIM_HEADERS {
        return Err(format!(
            "{plugin}: `{field}` supports at most {MAX_OUTPUT_CLAIM_HEADERS} entries"
        ));
    }
    let mut mappings: Vec<ClaimHeaderMapping> = Vec::with_capacity(object.len());
    for (index, (claim_path, header_value)) in object.iter().enumerate() {
        let parsed_claim_path = parse_claim_path_value(
            &format!("{field}[{index}].claim"),
            &Value::String(claim_path.clone()),
            plugin,
        )?;
        validate_claim_path_bounds(&parsed_claim_path, field, index, plugin)?;
        let raw_header = header_value.as_str().ok_or_else(|| {
            format!("{plugin}: `{field}[{index}].header` must be a header name string")
        })?;
        let header_name = normalize_bounded_destination(raw_header, field, index, plugin)?;
        reject_duplicate_destination(&mappings, &header_name, field, plugin)?;
        let metadata_key = format!("{metadata_prefix}{header_name}");
        mappings.push(ClaimHeaderMapping {
            claim_path: parsed_claim_path,
            metadata_key,
            destination_header: header_name,
        });
    }
    Ok(mappings)
}

fn validate_claim_path_bounds(
    claim_path: &str,
    field: &str,
    index: usize,
    plugin: &str,
) -> Result<(), String> {
    if claim_path.len() > MAX_OUTPUT_CLAIM_PATH_LEN
        || claim_path
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(format!(
            "{plugin}: `{field}[{index}].claim` must be at most \
             {MAX_OUTPUT_CLAIM_PATH_LEN} bytes and contain no whitespace or control characters"
        ));
    }
    Ok(())
}

/// Normalize a destination header and apply the shared length and strict
/// reserved-target gates both mapping forms enforce.
fn normalize_bounded_destination(
    raw_header: &str,
    field: &str,
    index: usize,
    plugin: &str,
) -> Result<String, String> {
    let header_name =
        normalize_allowed_header(raw_header, plugin, &format!("{field}[{index}].header"))?;
    if header_name.len() > MAX_OUTPUT_CLAIM_HEADER_NAME_LEN {
        return Err(format!(
            "{plugin}: `{field}[{index}].header` must be at most \
             {MAX_OUTPUT_CLAIM_HEADER_NAME_LEN} bytes"
        ));
    }
    if is_output_claim_reserved_header(&header_name) {
        return Err(format!(
            "{plugin}: `{field}` cannot target framing, provenance, credential-bearing, \
             or gateway-reserved header {header_name:?}"
        ));
    }
    Ok(header_name)
}

/// Two mappings naming the same destination would derive the same metadata
/// key, so whichever claim resolved last would decide the gateway-asserted
/// value. Refuse that at load instead of resolving it by declaration order.
fn reject_duplicate_destination(
    mappings: &[ClaimHeaderMapping],
    header_name: &str,
    field: &str,
    plugin: &str,
) -> Result<(), String> {
    // Compare as a CGI-style backend reads the names: `X_Tenant_Id` and
    // `x-tenant-id` collapse into one variable there.
    if mappings.iter().any(|mapping| {
        crate::proxy::headers::field_names_equivalent_for_backends(
            &mapping.destination_header,
            header_name,
        )
    }) {
        return Err(format!(
            "{plugin}: `{field}` declares header {header_name:?} more than once; \
             a destination may be asserted from exactly one claim"
        ));
    }
    Ok(())
}

/// Parse the ARRAY form of a claim → header mapping list.
///
/// Istio `RequestAuthentication.jwtRules[].outputClaimToHeaders` is an ordered
/// LIST of `{header, claim}` pairs, not a claim-keyed map: the same claim may
/// legitimately be published to two different headers. An object shape
/// (`parse_claim_headers`) cannot express that, so the mesh projection carries
/// the list shape and this parser resolves it into the same
/// [`ClaimHeaderMapping`] the object form produces.
///
/// Two entries naming the SAME destination header are rejected rather than
/// resolved by declaration order: both would derive the same metadata key, so
/// whichever claim happened to resolve last would decide the gateway-asserted
/// value. A configuration whose meaning depends on that is refused at load.
pub fn parse_claim_header_list(
    config: &Map<String, Value>,
    field: &str,
    plugin: &str,
    metadata_prefix: &str,
) -> Result<Vec<ClaimHeaderMapping>, String> {
    let Some(value) = config.get(field) else {
        return Ok(Vec::new());
    };
    let entries = value.as_array().ok_or_else(|| {
        format!(
            "{plugin}: `{field}` must be an array, got: {value:?}",
            value = value.to_string()
        )
    })?;
    if entries.len() > MAX_OUTPUT_CLAIM_HEADERS {
        return Err(format!(
            "{plugin}: `{field}` supports at most {MAX_OUTPUT_CLAIM_HEADERS} entries"
        ));
    }
    let mut mappings: Vec<ClaimHeaderMapping> = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let object = entry
            .as_object()
            .ok_or_else(|| format!("{plugin}: `{field}[{index}]` must be an object"))?;
        for key in object.keys() {
            if key != "claim" && key != "header" {
                return Err(format!(
                    "{plugin}: `{field}[{index}]` does not support field {key:?}"
                ));
            }
        }
        let claim_value = object
            .get("claim")
            .ok_or_else(|| format!("{plugin}: `{field}[{index}].claim` is required"))?;
        let claim_path =
            parse_claim_path_value(&format!("{field}[{index}].claim"), claim_value, plugin)?;
        validate_claim_path_bounds(&claim_path, field, index, plugin)?;
        let raw_header = object
            .get("header")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{plugin}: `{field}[{index}].header` must be a string"))?;
        let header_name = normalize_bounded_destination(raw_header, field, index, plugin)?;
        reject_duplicate_destination(&mappings, &header_name, field, plugin)?;
        mappings.push(ClaimHeaderMapping {
            metadata_key: format!("{metadata_prefix}{header_name}"),
            claim_path,
            destination_header: header_name,
        });
    }
    Ok(mappings)
}

/// Stage the values for an `outputClaimToHeaders`-style mapping list.
///
/// Differs from [`emit_claim_headers_to_attempt`] only in the value
/// conversion: Istio `ClaimToHeader` publishes nonblank string, integer, and
/// boolean claims only. Arrays, objects, null, floating-point / non-integer
/// numbers, blank strings, and header-illegal values leave the destination
/// absent. The destination was already stripped of any client-supplied value by
/// [`apply_claim_headers_from_context`].
pub fn emit_output_claim_headers_to_attempt(
    attempt: &mut AuthenticationAttempt,
    claims: &Value,
    mappings: &[ClaimHeaderMapping],
    _separator: &str,
) {
    for mapping in mappings {
        let Some(value) = output_claim_value_for_header(claims, &mapping.claim_path) else {
            continue;
        };
        attempt.stage_claim_header(mapping.metadata_key.clone(), value);
    }
}

/// Render one claim as an output-header value, or `None` when it cannot be
/// represented under Istio `ClaimToHeader` semantics. Never logs or returns
/// the claim value on refusal.
fn output_claim_value_for_header(claims: &Value, claim_path: &str) -> Option<String> {
    let rendered = render_istio_output_claim(resolve_claim_path(claims, claim_path)?)?;
    if rendered.trim().is_empty() {
        return None;
    }
    // One validated token may fan a claim out to every configured destination.
    // Bound each published value before staging clones it up to 16 times.
    if rendered.len() > MAX_OUTPUT_CLAIM_VALUE_LEN {
        return None;
    }
    // The same complete `HeaderValue` gate the outbound adapters apply, so a
    // claim carrying CR/LF or other control bytes can never be spliced into
    // the backend-bound request.
    crate::util::http_headers::header_value_from_text(&rendered).ok()?;
    Some(rendered)
}

fn render_istio_output_claim(value: &Value) -> Option<String> {
    match value {
        Value::String(value) => (!value.trim().is_empty()).then(|| value.clone()),
        Value::Number(number) => number
            .as_i64()
            .map(|value| value.to_string())
            .or_else(|| number.as_u64().map(|value| value.to_string())),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

pub fn emit_claim_headers_to_attempt(
    attempt: &mut AuthenticationAttempt,
    claims: &Value,
    mappings: &[ClaimHeaderMapping],
    separator: &str,
) {
    for mapping in mappings {
        let Some(value) = claim_value_for_header(claims, &mapping.claim_path, separator) else {
            continue;
        };
        attempt.stage_claim_header(mapping.metadata_key.clone(), value);
    }
}

/// Resolve configured mappings once for a cacheable normalized authorization
/// result. The returned index refers to the immutable provider mapping table,
/// so cache entries retain only provider-controlled header values rather than
/// duplicating configuration-owned metadata keys and destination names.
pub fn normalized_claim_header_values(
    claims: &Value,
    mappings: &[ClaimHeaderMapping],
    separator: &str,
) -> Vec<(usize, String)> {
    mappings
        .iter()
        .enumerate()
        .filter_map(|(mapping_index, mapping)| {
            claim_value_for_header(claims, &mapping.claim_path, separator)
                .map(|value| (mapping_index, value))
        })
        .collect()
}

/// Install verified claim values into the backend request headers.
///
/// `claim_headers` destinations are gateway-owned and always sanitized: every
/// destination this plugin instance owns is removed case-insensitively (covering
/// duplicate and case-variant client headers) *before* any verified value is
/// installed. A claim that is missing, null, empty, of an unusable type, or that
/// belongs to a principal this instance did not authenticate therefore leaves the
/// destination **absent** rather than preserving attacker-controlled client
/// input.
///
/// Sanitization is claimed once per destination per request. The first instance
/// that owns a destination strips the client value; a later instance that shares
/// the same destination will not erase a value an earlier instance already
/// installed, and no instance ever touches a destination it does not own.
///
/// Both sanitization *and* installation are scoped to the owned destination set.
/// Instances of the same plugin type share a `claim_headers` metadata prefix, so
/// consuming every pending key under that prefix would let an instance that runs
/// earlier install — and thereby drain — a value staged by the instance that
/// actually owns and authenticated that destination; the true owner would then
/// sanitize the value away with nothing left to reinstall.
pub fn apply_claim_headers_from_context(
    ctx: &mut RequestContext,
    headers: &mut HashMap<String, String>,
    destinations: &ClaimHeaderDestinations,
) {
    if destinations.is_empty() {
        return;
    }
    let newly_claimed = sanitize_owned_claim_header_destinations(ctx, headers, destinations);
    let mut installed_keys: Vec<&str> = Vec::new();
    for (index, (metadata_key, header_name)) in destinations.entries().enumerate() {
        if let Some(value) = ctx
            .plugin_state_opt_mut()
            .and_then(|state| state.pending_claim_headers.remove(metadata_key))
        {
            // Current authorized state for the final gateway-assertion pass:
            // only this exact value survives it.
            ctx.record_installed_request_assertion(header_name, &value);
            headers.insert(header_name.to_string(), value);
            installed_keys.push(destinations.sanitization_keys[index].as_str());
        }
    }
    // A destination this instance sanitized for this request and filled with
    // nothing is cleared: any earlier owner's value (an OPA decision header of
    // the same name, say) is retired rather than left as stale provenance. A
    // destination an earlier claim instance already claimed keeps that
    // instance's decision.
    for (index, (_, header_name)) in destinations.entries().enumerate() {
        let key = destinations.sanitization_keys[index].as_str();
        if newly_claimed[index] && !installed_keys.contains(&key) {
            ctx.record_cleared_request_assertion(header_name);
        }
    }
}

/// Strip every copy and spelling of the destinations this instance owns,
/// without installing anything, except an exact `(name, value)` pair an
/// admitted owner already installed for this request.
///
/// Used through [`crate::plugins::Plugin::sanitize_owned_request_headers`]
/// when the owning instance's execution trigger skips the request: it
/// authenticated nothing and installs nothing, but a client copy of a
/// destination it owns must still never reach the backend as a gateway claim
/// assertion. Provenance is the shared per-request install record
/// (`RequestContext::record_installed_request_assertion`) every owner writes
/// (a claim sibling, an OPA decision header, the forwarded SPIFFE ID), so a
/// value another admitted owner of the same name installed survives, while
/// every unverified copy goes. An admitted claim sibling that runs later
/// still sanitizes and installs as usual.
pub fn sanitize_claim_header_destinations(
    ctx: &mut RequestContext,
    headers: &mut HashMap<String, String>,
    destinations: &ClaimHeaderDestinations,
) {
    if destinations.is_empty() {
        return;
    }
    // The precomputed backend-equivalence keys name the same classes as the
    // destinations, so the skip path allocates nothing.
    let owned = destinations.sanitization_keys.as_slice();
    crate::plugins::strip_uninstalled_request_assertions(ctx, headers, owned);
}

/// Remove every gateway-owned destination this instance still has to claim.
///
/// Runs before installation so an absent, wrong-type, or unusable claim can
/// never leave a client-supplied value in place. Removal is case-insensitive
/// because the effective `before_proxy` map is not guaranteed to be all
/// lowercase: hyper normalizes wire field names, but plugins and transformers
/// insert operator-cased names, so a lowercase insert alone could leave an
/// `X-Authenticated-Email` variant beside the gateway's value. It also treats
/// `_` as `-` ([`crate::proxy::headers::field_names_equivalent_for_backends`]):
/// a client `X_Authenticated_Email` reaches a CGI-style backend as the same
/// variable as the gateway's `x-authenticated-email`.
///
/// Returns, per destination entry, whether THIS call claimed its sanitization
/// (no earlier instance had).
fn sanitize_owned_claim_header_destinations(
    ctx: &mut RequestContext,
    headers: &mut HashMap<String, String>,
    destinations: &ClaimHeaderDestinations,
) -> Vec<bool> {
    if destinations.is_empty() {
        return Vec::new();
    }
    let sanitized = ctx.plugin_state_mut();
    let newly_claimed: Vec<bool> = destinations
        .sanitization_keys
        .iter()
        .map(|key| !sanitized.sanitized_claim_header_destinations.contains(key))
        .collect();
    headers.retain(|name, _| {
        !destinations
            .names()
            .zip(destinations.sanitization_keys.iter())
            .any(|(destination, key)| {
                !sanitized.sanitized_claim_header_destinations.contains(key)
                    && crate::proxy::headers::field_names_equivalent_for_backends(name, destination)
            })
    });
    for key in &destinations.sanitization_keys {
        if !sanitized.sanitized_claim_header_destinations.contains(key) {
            sanitized
                .sanitized_claim_header_destinations
                .insert(key.clone());
        }
    }
    newly_claimed
}

/// A destination name as a CGI-style backend reads it: ASCII-lowercased with
/// `_` folded to `-` (see `field_names_equivalent_for_backends`).
fn backend_equivalence_key(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

pub fn parse_separator(
    config: &Map<String, Value>,
    field: &str,
    plugin: &str,
    default_value: &str,
) -> Result<String, String> {
    let Some(value) = config.get(field) else {
        return Ok(default_value.to_string());
    };
    let raw = value.as_str().ok_or_else(|| {
        format!(
            "{plugin}: `{field}` must be a string, got: {value:?}",
            value = value.to_string()
        )
    })?;
    if raw.is_empty() {
        return Err(format!("{plugin}: `{field}` must not be empty"));
    }
    Ok(raw.to_string())
}

/// Resolve one mapped claim into a header value, or `None` when the claim is
/// absent, null, of an unusable type, or carries no non-whitespace content.
///
/// Returning `None` is what makes the destination absent after sanitization, so
/// an empty or blank claim must never yield `Some("")` — a backend that trusts
/// the destination would otherwise see a gateway-asserted empty identity.
///
/// The value passes the same gate as the output path (issue #6620): at most
/// [`MAX_OUTPUT_CLAIM_VALUE_LEN`] bytes, with an array join bounded while it is
/// built, and a complete `HeaderValue` check so a claim carrying CR/LF or other
/// control bytes leaves the destination absent instead of reaching the
/// outbound header conversion. Never logs or returns the claim on refusal.
fn claim_value_for_header(claims: &Value, claim_path: &str, separator: &str) -> Option<String> {
    let value = match resolve_claim_path(claims, claim_path)? {
        Value::String(value) => {
            if value.len() > MAX_OUTPUT_CLAIM_VALUE_LEN {
                return None;
            }
            value.clone()
        }
        Value::Array(values) => bounded_claim_join(values, separator)?,
        _ => return None,
    };
    if value.trim().is_empty() {
        return None;
    }
    crate::util::http_headers::header_value_from_text(&value).ok()?;
    Some(value)
}

/// Join the nonblank string members of an array claim, refusing (rather than
/// truncating) once the joined value would exceed
/// [`MAX_OUTPUT_CLAIM_VALUE_LEN`]. The bound is checked before each append, so
/// an oversized claim never allocates past the cap.
fn bounded_claim_join(values: &[Value], separator: &str) -> Option<String> {
    let mut joined = String::new();
    for part in values
        .iter()
        .filter_map(Value::as_str)
        .filter(|part| !part.trim().is_empty())
    {
        let separator_len = if joined.is_empty() {
            0
        } else {
            separator.len()
        };
        if joined.len() + separator_len + part.len() > MAX_OUTPUT_CLAIM_VALUE_LEN {
            return None;
        }
        if separator_len > 0 {
            joined.push_str(separator);
        }
        joined.push_str(part);
    }
    (!joined.is_empty()).then_some(joined)
}

fn normalize_allowed_header(raw_header: &str, plugin: &str, field: &str) -> Result<String, String> {
    let trimmed = raw_header.trim();
    if trimmed.is_empty() {
        return Err(format!("{plugin}: `{field}` header name must not be empty"));
    }
    let header = HeaderName::from_bytes(trimmed.as_bytes())
        .map_err(|e| format!("{plugin}: `{field}` header name is invalid: {e}"))?
        .as_str()
        .to_string();
    if crate::proxy::headers::is_consumer_assertion_header(&header) {
        return Err(format!(
            "{plugin}: `{field}` cannot target {header:?}: the `x-consumer-*` namespace is \
             gateway-owned consumer assertion metadata"
        ));
    }
    if is_reserved_header(&header) {
        return Err(format!(
            "{plugin}: `{field}` cannot target reserved header {header:?}"
        ));
    }
    Ok(header)
}

/// Headers a claim mapping may never write. The whole gateway-owned
/// `x-consumer-*` namespace is reserved
/// ([`crate::proxy::headers::is_consumer_assertion_header`]), not only the
/// two identity fields the gateway itself asserts, and so is the gateway's
/// `X-Ferrum-Hops` loop-guard count
/// ([`crate::proxy::hop_limit::is_proxy_hops_header`]).
pub fn is_reserved_header(name: &str) -> bool {
    crate::proxy::headers::is_consumer_assertion_header(name)
        || crate::proxy::hop_limit::is_proxy_hops_header(name)
        || matches!(
            name.to_ascii_lowercase().as_str(),
            "host"
                | "connection"
                | "te"
                | "keep-alive"
                | "transfer-encoding"
                | "upgrade"
                | "proxy-authorization"
                | "authorization"
        )
}

/// Headers that a validated JWT claim must never be allowed to synthesize.
///
/// Both `claim_headers` (object form) and `output_claim_headers` (list form)
/// enforce this list (issue #6620). It is stricter than [`is_reserved_header`],
/// which still decides which names the legacy error message calls "reserved".
/// Names are compared as a CGI-style backend reads them: `X_Real_IP` is
/// reserved like `X-Real-IP` (`field_names_equivalent_for_backends`). Mesh
/// `outputClaimToHeaders` admission uses the same predicate; a
/// RequestAuthentication it refuses fails closed (issue #6656).
pub fn is_output_claim_reserved_header(name: &str) -> bool {
    let lowercase = backend_equivalence_key(name);
    is_reserved_header(&lowercase)
        || matches!(
            lowercase.as_str(),
            "baggage"
                | "content-length"
                | "cookie"
                | "expect"
                | "forwarded"
                | "proxy-authenticate"
                | "proxy-connection"
                | "trailer"
                | "via"
                | "x-real-ip"
        )
        || lowercase.starts_with("x-ferrum-")
        || lowercase.starts_with("x-forwarded-")
        // Claim destinations must be application-specific headers: every
        // standard HTTP request field a transport, client library or the
        // gateway may write after the final gateway-assertion pass is refused
        // (the one shared list, used by every owned-name validator).
        || crate::proxy::headers::is_reserved_assertion_destination(&lowercase)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_reserved_header_target() {
        let config = json!({"claim_headers": {"sub": "Authorization"}});
        let err = parse_claim_headers(
            config.as_object().expect("object"),
            "claim_headers",
            "test",
            "test.",
        )
        .expect_err("reserved header should reject");
        assert!(err.contains("reserved"));
    }

    fn parse_object(config: serde_json::Value) -> Result<Vec<ClaimHeaderMapping>, String> {
        parse_claim_headers(
            config.as_object().expect("object"),
            "claim_headers",
            "test",
            "test.",
        )
    }

    #[test]
    fn legacy_claim_value_refuses_header_illegal_and_oversized_values() {
        let cap = MAX_OUTPUT_CLAIM_VALUE_LEN;
        let claims = json!({
            "crlf": "alice\r\nx-injected: 1",
            "lf": "alice\nx-injected: 1",
            "nul": "alice\u{0}",
            "array_crlf": ["admin", "editor\r\nx-injected: 1"],
            "at_cap": "a".repeat(cap),
            "over_cap": "a".repeat(cap + 1),
            "array_at_cap": ["a".repeat(cap - 2), "b"],
            "array_over_cap": ["a".repeat(cap - 1), "b"],
            "huge_array": vec!["role"; 100_000],
            "ok": "alice@example.com",
        });
        for refused in [
            "crlf",
            "lf",
            "nul",
            "array_crlf",
            "over_cap",
            "array_over_cap",
            "huge_array",
        ] {
            assert_eq!(
                claim_value_for_header(&claims, refused, ","),
                None,
                "{refused} must leave the destination absent"
            );
        }
        assert_eq!(
            claim_value_for_header(&claims, "at_cap", ",").map(|value| value.len()),
            Some(cap)
        );
        assert_eq!(
            claim_value_for_header(&claims, "array_at_cap", ",").map(|value| value.len()),
            Some(cap)
        );
        assert_eq!(
            claim_value_for_header(&claims, "ok", ",").as_deref(),
            Some("alice@example.com")
        );
        // The cacheable introspection view goes through the same gate.
        let mappings = vec![ClaimHeaderMapping {
            claim_path: "crlf".to_string(),
            metadata_key: "p.x-user".to_string(),
            destination_header: "x-user".to_string(),
        }];
        assert!(normalized_claim_header_values(&claims, &mappings, ",").is_empty());
    }

    #[test]
    fn object_form_shares_the_list_form_bounds() {
        let too_many: serde_json::Map<String, serde_json::Value> = (0..=MAX_OUTPUT_CLAIM_HEADERS)
            .map(|index| (format!("claim{index}"), json!(format!("x-claim-{index}"))))
            .collect();
        let error = parse_object(json!({"claim_headers": too_many})).expect_err("17 entries");
        assert!(error.contains("at most 16 entries"), "{error}");

        let at_cap: serde_json::Map<String, serde_json::Value> = (0..MAX_OUTPUT_CLAIM_HEADERS)
            .map(|index| (format!("claim{index}"), json!(format!("x-claim-{index}"))))
            .collect();
        assert_eq!(
            parse_object(json!({"claim_headers": at_cap}))
                .expect("16 entries")
                .len(),
            MAX_OUTPUT_CLAIM_HEADERS
        );

        let error = parse_object(json!({"claim_headers": {"sub": "X-User", "email": "x-user"}}))
            .expect_err("duplicate destination");
        assert!(error.contains("more than once"), "{error}");
        // Backend-equivalent spellings are the same destination.
        let error = parse_object(
            json!({"claim_headers": {"tenant": "X-Tenant-Id", "role": "X_Tenant_Id"}}),
        )
        .expect_err("underscore-equivalent duplicate destination");
        assert!(error.contains("more than once"), "{error}");

        for reserved in [
            "cookie",
            "Content-Length",
            "x-forwarded-user",
            "X-Ferrum-Anything",
            "forwarded",
            "via",
            "x-real-ip",
            "X_Real_IP",
            "X_Forwarded_For",
            "X_Ferrum_Anything",
            "Content_Length",
        ] {
            let error = parse_object(json!({"claim_headers": {"sub": reserved}}))
                .expect_err("strict reserved destination");
            assert!(error.contains("reserved"), "{reserved}: {error}");
        }

        let long_path = "a".repeat(MAX_OUTPUT_CLAIM_PATH_LEN + 1);
        let error = parse_object(json!({"claim_headers": {long_path: "x-user"}}))
            .expect_err("long claim path");
        assert!(error.contains("claim"), "{error}");

        let long_header = format!("x-{}", "a".repeat(MAX_OUTPUT_CLAIM_HEADER_NAME_LEN));
        let error = parse_object(json!({"claim_headers": {"sub": long_header}}))
            .expect_err("long header name");
        assert!(error.contains("at most"), "{error}");

        let error = parse_object(json!({"claim_headers": ["secret-value"]}))
            .expect_err("non-object claim_headers");
        assert!(!error.contains("secret-value"), "{error}");
    }

    #[test]
    fn list_form_folds_underscores_for_reserved_and_duplicate_destinations() {
        let parse_list = |config: serde_json::Value| {
            parse_claim_header_list(
                config.as_object().expect("object"),
                "output_claim_headers",
                "test",
                "test.",
            )
        };
        for reserved in ["X_Real_IP", "X_Forwarded_For", "X_Ferrum_Anything"] {
            let error =
                parse_list(json!({"output_claim_headers": [{"header": reserved, "claim": "sub"}]}))
                    .expect_err("underscore spelling of a reserved destination");
            assert!(error.contains("reserved"), "{reserved}: {error}");
        }
        let error = parse_list(json!({"output_claim_headers": [
            {"header": "X-Tenant-Id", "claim": "tenant"},
            {"header": "X_Tenant_Id", "claim": "role"}
        ]}))
        .expect_err("underscore-equivalent duplicate destination");
        assert!(error.contains("more than once"), "{error}");
    }

    #[test]
    fn emits_string_and_array_claims() {
        let mapping = vec![
            ClaimHeaderMapping {
                claim_path: "email".to_string(),
                metadata_key: "p.x-user-email".to_string(),
                destination_header: "x-user-email".to_string(),
            },
            ClaimHeaderMapping {
                claim_path: "roles".to_string(),
                metadata_key: "p.x-user-roles".to_string(),
                destination_header: "x-user-roles".to_string(),
            },
        ];
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/".into());
        let mut attempt = AuthenticationAttempt::new();
        emit_claim_headers_to_attempt(
            &mut attempt,
            &json!({"email": "a@example.com", "roles": ["admin", "editor"]}),
            &mapping,
            ",",
        );
        crate::plugins::utils::auth_flow::commit_authentication_attempt(
            &mut ctx,
            attempt,
            crate::plugins::utils::auth_flow::VerifyOutcome::success(
                None,
                Some("accepted-principal".to_string()),
                None,
            ),
            "test_auth",
            true,
        )
        .expect("attempt commits");
        assert_eq!(
            ctx.plugin_state()
                .and_then(|state| state.pending_claim_headers.get("p.x-user-email"))
                .map(String::as_str),
            Some("a@example.com")
        );
        assert_eq!(
            ctx.plugin_state()
                .and_then(|state| state.pending_claim_headers.get("p.x-user-roles"))
                .map(String::as_str),
            Some("admin,editor")
        );
    }
}
