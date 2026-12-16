//! HTTP header parsing helpers shared by proxy and plugins.

use std::collections::HashMap;

/// Build a header value from text: the one way Ferrum turns a `str` into a
/// [`http::HeaderValue`].
///
/// Accepts HTAB, SP through `~`, and obs-text (`0x80..=0xFF`, which is how a
/// UTF-8 value such as `café` reaches the wire byte for byte). Refuses NUL, CR,
/// LF, the other C0 controls, and DEL. That is the set RFC 9110 §5.5 allows in
/// a field value, and the set `HeaderValue::from_str` accepted through http
/// 1.5.
///
/// http 1.6 narrowed every string conversion (`HeaderValue::from_str`,
/// `str::parse`, `TryFrom<&str>` / `TryFrom<String>`, and therefore
/// `RequestBuilder::header(name, &str)` in reqwest and http) to visible ASCII,
/// while the byte constructors kept the RFC set. Ferrum forwards client and
/// backend field values it received, and admits operator-configured values,
/// with obs-text intact, so every site builds through this function (or, for a
/// `header(name, value)` builder, passes `value.as_bytes()`), and its
/// validators and builders keep agreeing whatever a later http release does to
/// the string conversions. Issue #8064; `tests/unit/util/http_header_value_tests.rs`
/// pins both the accepted set and the absence of the string conversions under
/// `src/`.
///
/// A value with obs-text has no `HeaderValue::to_str()` view; read such a value
/// with `as_bytes()`.
#[inline]
pub fn header_value_from_text(
    value: &str,
) -> Result<http::HeaderValue, http::header::InvalidHeaderValue> {
    http::HeaderValue::from_bytes(value.as_bytes())
}

/// Parse an explicit HTTP authority port using the RFC digit grammar.
/// Return its numeric value so routing and policy use one decimal spelling.
pub(crate) fn parse_authority_port(port: &str) -> Option<u16> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    port.parse().ok()
}

pub(crate) fn cache_control_has_directive(value: &str, directive: &str) -> bool {
    let mut segment_start = 0;
    let mut in_quote = false;
    let mut escaped = false;

    for (idx, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quote && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quote = !in_quote;
            continue;
        }
        if ch == ',' && !in_quote {
            if cache_control_segment_has_directive(&value[segment_start..idx], directive) {
                return true;
            }
            segment_start = idx + ch.len_utf8();
        }
    }

    cache_control_segment_has_directive(&value[segment_start..], directive)
}

fn cache_control_segment_has_directive(segment: &str, directive: &str) -> bool {
    let segment = segment.trim();
    let directive_name = segment
        .split_once('=')
        .map(|(name, _)| name.trim())
        .unwrap_or(segment);
    directive_name.eq_ignore_ascii_case(directive)
}

pub(crate) fn headers_have_cache_control_directive(
    headers: &HashMap<String, String>,
    directive: &str,
) -> bool {
    if headers
        .get("cache-control")
        .is_some_and(|value| cache_control_has_directive(value, directive))
    {
        return true;
    }

    headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("cache-control") && cache_control_has_directive(value, directive)
    })
}

pub(crate) fn etag_value_is_strong(value: &str) -> bool {
    !etag_value_is_weak(value)
}

fn etag_value_is_weak(value: &str) -> bool {
    let value = value.trim();
    let Some(rest) = value.strip_prefix("W/") else {
        return false;
    };
    let Some(opaque_tag) = rest.strip_prefix('"').and_then(|tag| tag.strip_suffix('"')) else {
        return false;
    };
    opaque_tag
        .bytes()
        .all(|byte| matches!(byte, 0x21 | 0x23..=0x7e | 0x80..=0xff))
}

pub(crate) fn headers_have_strong_etag(headers: &HashMap<String, String>) -> bool {
    headers
        .iter()
        .any(|(name, value)| name.eq_ignore_ascii_case("etag") && etag_value_is_strong(value))
}
