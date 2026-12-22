//! Cross-Origin Resource Sharing (CORS) plugin.
//!
//! Handles preflight OPTIONS requests and injects CORS response headers
//! (`Access-Control-Allow-Origin`, `-Methods`, `-Headers`, `-Credentials`, etc.).
//!
//! Supports exact origin matching and wildcard subdomain patterns (e.g.,
//! `"*.company.com"` matches `https://app.company.com`). When `allowed_origins`
//! contains `"*"`, all origins are allowed. Native preflight requests are
//! short-circuited with a 204 response unless forwarding is configured; Istio
//! projections preserve that API's local-200 and unmatched-request behavior.
//!
//! In addition to the plain-string forms, `allowed_origins` entries may be
//! Istio `StringMatch`-shaped objects — `{"exact": ...}`, `{"prefix": ...}`, or
//! `{"regex": ...}` — so a VirtualService `corsPolicy` that uses `exact` /
//! `prefix` / `regex` origin matchers can be projected onto this plugin.
//!
//! The two families are deliberately SEPARATE matcher semantics and must not be
//! conflated (issue #3254):
//!
//! - a plain STRING entry is NATIVE syntax: `"*"` is allow-all,
//!   `"*.company.com"` is the wildcard-subdomain pattern, and anything else is
//!   an exact origin canonicalized once at config time and compared
//!   case-insensitively;
//! - an OBJECT `{"exact": ...}` entry is Istio `StringMatch.exact`: a LITERAL,
//!   byte-for-byte, case-sensitive comparison against the request `Origin`
//!   header with no canonicalization and no wildcard interpretation. That is
//!   what makes `{"exact": "*.example.com"}` representable: it stays the
//!   literal string upstream assigns it and is NEVER reinterpreted as the
//!   native wildcard-subdomain syntax (which would widen the policy to every
//!   subdomain). The single documented exception is `{"exact": "*"}`, which
//!   Istio itself defines as allow-all.
//!
//! `prefix` is a literal byte-prefix of the request `Origin` header; `regex` is
//! an RE2 full match of the entire `Origin` (same semantics Ferrum already
//! applies to Istio `StringMatch` elsewhere), compiled once at config
//! construction/reload under the explicit byte/complexity/count bounds below
//! (issue #3253) — never per request. A matching origin is reflected verbatim
//! into `Access-Control-Allow-Origin`.
//!
//! Matcher breadth is classified once at construction (issue #4269) and shared
//! by the credentials interlock, `uses_strict_origin_policy`, and Istio/mesh
//! admission. Exact `*` plus credentials keeps the documented drop-credentials
//! contract; an effectively universal prefix or regex plus credentials is
//! refused. The matched origin used for reflection and trailer ownership is
//! private request state (issue #4296); `ctx.metadata["cors_origin"]` is a
//! write-only observability mirror.

use async_trait::async_trait;
use http::Method;
use http::header::HeaderName;
use regex::Regex;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use tracing::{debug, warn};
use url::{Host, Url};

use super::{Plugin, PluginResult, RequestContext};

/// Discrete response fields `finalize_cors_response` can write that sit
/// outside the open-ended `access-control-` family. Built once per process and
/// shared by both the per-instance plugin and the cache-internal finalizer.
///
/// `vary` is the only such field today: `cors_headers` merges a token list into
/// it, and a backend trailer could otherwise overwrite that merge. Every
/// `access-control-*` name — including trailer-only extensions the finite write
/// list never enumerates — is covered by [`CORS_RESPONSE_POLICY_PREFIXES`].
static CORS_RESPONSE_POLICY_NAMES: LazyLock<Vec<String>> =
    LazyLock::new(|| vec!["vary".to_string()]);

/// Open-ended CORS response-header family. Mirrors the case-insensitive
/// `access-control-` prefix `remove_access_control_headers` strips on every
/// CORS-owned response, so a trailer-only extension name
/// (`access-control-allow-private-network`, …) cannot bypass sanitization
/// merely by being absent from the finite write list and the initial map.
static CORS_RESPONSE_POLICY_PREFIXES: LazyLock<Vec<String>> =
    LazyLock::new(|| vec!["access-control-".to_string()]);

const DEFAULT_ALLOWED_METHODS: &[&str] =
    &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const DEFAULT_ALLOWED_HEADERS: &[&str] = &[
    "Accept",
    "Authorization",
    "Content-Type",
    "Origin",
    "X-Requested-With",
];
const ACCESS_CONTROL_HEADER_PREFIX: &[u8] = b"access-control-";

pub(crate) const CORS_FINALIZER_NAME: &str = "__cors_finalizer";

// ── Origin-matcher bounds (issue #3253) ───────────────────────────────────
//
// Every bound below is EXPLICIT and shared. The `cors` plugin, the Istio
// VirtualService translator (`config_sources::k8s::istio`), and the
// native/file mesh validator (`modes::mesh::config`) all admit origin matchers
// through these same predicates, so a matcher that passes a config boundary can
// never fail `CorsPlugin` construction later, and an over-budget matcher is
// refused with a field-specific diagnostic rather than dropped, approximated,
// or widened.

/// Maximum number of `allowed_origins` entries in ONE policy. A CORS policy is
/// evaluated linearly per cross-origin request, so an unbounded matcher list is
/// a per-request cost multiplier; 64 covers every realistic origin allow-list.
pub(crate) const MAX_ALLOWED_ORIGIN_ENTRIES: usize = 64;

/// Maximum byte length of a single origin matcher value (exact literal, native
/// string, prefix, or regex pattern). Real origins are well under 512 bytes;
/// the bound keeps a hostile source resource from shipping a megabyte pattern
/// into every proxy's plugin cache.
pub(crate) const MAX_ORIGIN_MATCHER_BYTES: usize = 512;

/// Maximum number of entries in ONE `allowed_methods`, `allowed_headers`, or
/// `exposed_headers` list. Like the origin list, these are scanned per
/// cross-origin request, intersected pairwise when policies compose, and
/// serialized into every allowed response, so they carry an explicit budget
/// instead of inheriting only the gateway-wide plugin-config size cap. Shared
/// with the Istio translator and the mesh validator.
pub(crate) const MAX_CORS_TOKEN_LIST_ENTRIES: usize = 128;

/// Maximum byte length of one method or header-name token in those lists.
pub(crate) const MAX_CORS_TOKEN_BYTES: usize = 256;

/// Compiled-program byte ceiling for one origin regex. The regex crate is
/// finite-automaton based (no catastrophic backtracking), but an adversarial
/// pattern can still compile to a very large program; bound it explicitly
/// instead of inheriting the crate default (10 MiB).
const ORIGIN_REGEX_SIZE_LIMIT: usize = 64 * 1024;

/// Lazy-DFA cache ceiling for one origin regex, bounding per-match memory.
const ORIGIN_REGEX_DFA_SIZE_LIMIT: usize = 64 * 1024;

/// Maximum AST nesting depth for one origin regex — the explicit complexity
/// bound (the crate default is 250).
const ORIGIN_REGEX_NEST_LIMIT: u32 = 24;

/// Fixed synthetic HTTPS origins used to detect an effectively universal regex
/// at construction (issue #4269). Constant-size, no network, no attacker-
/// amplified cost: each compiled matcher is probed against this closed set
/// once on the cold path.
///
/// The probes are reserved DNS-shaped hosts only (`.invalid` / `.example` /
/// `.test`), so a reasonable host-constraining policy such as
/// `https://.*\.example\.com` cannot match every probe, while `.*` and
/// `https://.*` do. IP-literal probes are deliberately absent (issue #4521):
/// universality is a conjunction over the whole group, and an ordinary
/// hostname character class such as `[\w.-]+` or `[a-z0-9.-]+` never matches
/// `https://[::1]`, so a single IP-literal probe cleared the conjunction and
/// let a scheme-universal hostname regex classify `Strict` — admitting it with
/// credentials. Removing probes only makes the conjunction easier to satisfy,
/// i.e. strictly more matchers classify `EffectivelyUniversal`: the
/// fail-closed direction.
const ORIGIN_REGEX_HTTPS_UNIVERSALITY_PROBES: &[&str] =
    &["https://a.invalid", "https://b.example", "https://z.test"];

/// HTTP counterpart of [`ORIGIN_REGEX_HTTPS_UNIVERSALITY_PROBES`]. A regex that
/// matches every probe in either group is scheme-universal: it would reflect
/// an arbitrary origin of that scheme under `allow_credentials`.
const ORIGIN_REGEX_HTTP_UNIVERSALITY_PROBES: &[&str] =
    &["http://a.invalid", "http://b.example", "http://z.test"];

/// Browser extensions can issue credentialed cross-origin requests too. Keep
/// scheme-wide extension matchers from bypassing the same interlock merely
/// because they do not admit HTTP(S) origins.
const ORIGIN_REGEX_CHROME_EXTENSION_UNIVERSALITY_PROBES: &[&str] = &[
    "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
];

const ORIGIN_REGEX_MOZ_EXTENSION_UNIVERSALITY_PROBES: &[&str] = &[
    "moz-extension://00000000-0000-4000-8000-000000000000",
    "moz-extension://11111111-1111-4111-8111-111111111111",
];

/// Construction-time breadth of one origin matcher or of a whole policy.
///
/// This is the single classifier used by the credentials interlock,
/// [`CorsPlugin::uses_strict_origin_policy`], and Istio/mesh admission so those
/// surfaces cannot drift (issue #4269).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OriginPolicyBreadth {
    /// Explicit allow-all: native `"*"` or Istio `{exact: "*"}`.
    Wildcard,
    /// An opaque exact `null`, a `*.suffix` wildcard whose suffix is a single
    /// label or a public suffix, or a prefix/regex that admits every origin (or
    /// every origin of a scheme). Not the `AllowedOrigins::Wildcard` variant,
    /// but equivalent for credentialed reflection.
    EffectivelyUniversal,
    /// Constrains origins to a non-universal set.
    Strict,
}

/// One origin matcher as inspected by [`origin_matcher_breadth`]. Plugin
/// construction, Istio translation, and native/file mesh validation all go
/// through this enum so the three cannot disagree on what "universal" means.
#[derive(Debug, Clone, Copy)]
pub(crate) enum OriginMatcherSpec<'a> {
    /// Native `"*"` or Istio `{exact: "*"}`.
    AllowAll,
    /// Native exact or Istio literal exact. The opaque serialized origin
    /// `null` is non-strict because unrelated sandboxed/file origins collapse
    /// to that same value.
    Exact(&'a str),
    /// Native `*.suffix` wildcard-subdomain string, as configured (`*.` form).
    /// An entry the wildcard validator refuses is not classified universal —
    /// the caller already refused it at admission.
    WildcardSubdomain(&'a str),
    Prefix(&'a str),
    /// Already-compiled regex (plugin construction).
    CompiledRegex(&'a Regex),
    /// Regex pattern string (Istio/mesh cold path). Compiles under the same
    /// bounds as [`compile_origin_regex`]; an uncompilable pattern is not
    /// treated as universal — the caller already refused it at admission.
    RegexPattern(&'a str),
}

/// Classify one origin matcher. Construction-time, deterministic, and the only
/// breadth predicate the credentials interlock, strict-policy diagnostic, and
/// Istio/mesh admission may use.
pub(crate) fn origin_matcher_breadth(spec: OriginMatcherSpec<'_>) -> OriginPolicyBreadth {
    match spec {
        OriginMatcherSpec::AllowAll => OriginPolicyBreadth::Wildcard,
        OriginMatcherSpec::Exact(value) => {
            if value == "null" {
                OriginPolicyBreadth::EffectivelyUniversal
            } else {
                OriginPolicyBreadth::Strict
            }
        }
        OriginMatcherSpec::WildcardSubdomain(pattern) => match validate_wildcard_origin(pattern) {
            Ok(suffix) if wildcard_suffix_is_effectively_universal(&suffix) => {
                OriginPolicyBreadth::EffectivelyUniversal
            }
            _ => OriginPolicyBreadth::Strict,
        },
        OriginMatcherSpec::Prefix(prefix) => {
            if origin_prefix_is_effectively_universal(prefix) {
                OriginPolicyBreadth::EffectivelyUniversal
            } else {
                OriginPolicyBreadth::Strict
            }
        }
        OriginMatcherSpec::CompiledRegex(re) => {
            if origin_regex_is_effectively_universal(re) {
                OriginPolicyBreadth::EffectivelyUniversal
            } else {
                OriginPolicyBreadth::Strict
            }
        }
        OriginMatcherSpec::RegexPattern(pattern) => match compile_origin_regex(pattern) {
            Ok(re) => origin_matcher_breadth(OriginMatcherSpec::CompiledRegex(&re)),
            Err(_) => OriginPolicyBreadth::Strict,
        },
    }
}

/// Map one projected `allowed_origins` JSON entry (native string or Istio
/// object) onto [`OriginMatcherSpec`]. `None` means the entry is not a
/// recognized matcher — callers have already fail-closed those at admission.
pub(crate) fn origin_matcher_spec_from_entry(origin: &Value) -> Option<OriginMatcherSpec<'_>> {
    match origin {
        Value::String(value) if value == "*" => Some(OriginMatcherSpec::AllowAll),
        // Native plain strings starting with `*` are wildcard-subdomain
        // patterns at plugin construction; classify them the same way here.
        Value::String(value) if value.starts_with('*') => {
            Some(OriginMatcherSpec::WildcardSubdomain(value))
        }
        Value::String(value) => Some(OriginMatcherSpec::Exact(value)),
        Value::Object(map) => {
            if let Some(exact) = map.get("exact").and_then(Value::as_str) {
                return Some(if exact == "*" {
                    OriginMatcherSpec::AllowAll
                } else {
                    OriginMatcherSpec::Exact(exact)
                });
            }
            if let Some(prefix) = map.get("prefix").and_then(Value::as_str) {
                return Some(OriginMatcherSpec::Prefix(prefix));
            }
            if let Some(regex) = map.get("regex").and_then(Value::as_str) {
                return Some(OriginMatcherSpec::RegexPattern(regex));
            }
            None
        }
        _ => None,
    }
}

/// Whether one projected `allowed_origins` entry is wildcard or effectively
/// universal. Shared Istio/mesh admission screen (issue #4269).
///
/// Istio translation deliberately screens with the reserved-name probe set
/// only, not the host-pinning proof. A credentialed policy that is only
/// unprovable (for example `^https://[a-z]{2,}\.com$`) is therefore still
/// projected, and `cors` construction then refuses it. `cors` is registered
/// fail-closed, so the reload is rejected and the last published policy keeps
/// serving. Deferring it instead would publish the route with no CORS
/// ownership, letting a backend's own permissive CORS headers through.
pub(crate) fn allowed_origin_entry_is_non_strict(origin: &Value) -> bool {
    // Projected entries never carry a compiled regex; `RegexPattern` is the
    // only regex form `origin_matcher_spec_from_entry` returns.
    origin_matcher_spec_from_entry(origin).is_some_and(|spec| match spec {
        OriginMatcherSpec::RegexPattern(pattern) => compile_origin_regex(pattern)
            .is_ok_and(|re| origin_regex_matches_universality_probes(&re)),
        OriginMatcherSpec::WildcardSubdomain(_) => false,
        other => origin_matcher_breadth(other) != OriginPolicyBreadth::Strict,
    })
}

/// Whether a validated wildcard-subdomain suffix (`.example.com`, as stored
/// by [`validate_wildcard_origin`]) admits hosts that anyone can register.
///
/// `*.com` or `*.co.uk` matches every site under a TLD or public registry
/// suffix, and `*.github.io` every tenant of a shared hosting suffix, so for
/// credentialed reflection they are as broad as `*`. A suffix is therefore
/// strict only when it has at least two labels, is not itself a public suffix
/// (ICANN or private section of the Public Suffix List), and is not the parent
/// of a wildcard rule (`*.run.app` makes every `<x>.run.app` a public suffix,
/// so `*.run.app` as an origin wildcard covers independent tenants). A suffix
/// the list does not resolve is treated as universal (fail closed).
///
/// A domain with any PSL rule strictly beneath it (`amazonaws.com`, above
/// `s3.amazonaws.com`) is universal too, because the wildcard covers that
/// subtree's independent tenants. The `psl` crate exposes lookups only, so
/// those ancestors come from a generated index of the same list
/// (`cors_psl_ancestors.rs`).
pub(crate) fn wildcard_suffix_is_effectively_universal(suffix: &str) -> bool {
    let domain = suffix.strip_prefix('.').unwrap_or(suffix);
    let domain = domain
        .strip_suffix('.')
        .unwrap_or(domain)
        .to_ascii_lowercase();
    if domain.is_empty() || !domain.contains('.') {
        return true;
    }
    // A numeric final label is an IP-literal fragment (`1.1` in `*.1.1`), not
    // a DNS suffix with a registrable owner.
    if domain
        .rsplit('.')
        .next()
        .is_none_or(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return true;
    }
    if psl::suffix_str(&domain).is_none_or(|public_suffix| public_suffix == domain) {
        return true;
    }
    if psl_ancestors::PSL_SUFFIX_ANCESTORS
        .binary_search(&domain.as_str())
        .is_ok()
    {
        return true;
    }
    let child = format!("{WILDCARD_RULE_PROBE_LABEL}.{domain}");
    psl::suffix_str(&child).is_none_or(|public_suffix| public_suffix == child)
}

#[path = "cors_psl_ancestors.rs"]
mod psl_ancestors;

/// Label placed under a wildcard suffix to detect a PSL wildcard rule
/// (`*.<domain>`) directly beneath it. Chosen so no exception rule names it.
const WILDCARD_RULE_PROBE_LABEL: &str = "ferrum-psl-probe";

/// Positive proof that every origin a regex admits has a host pinned to a
/// registrable domain (or below one).
///
/// The pattern is parsed with `regex-syntax` and its literal **suffixes** are
/// extracted: every match must end with one of them. Each must either be
/// exact (the whole match, so the origin is fully literal), contain the scheme
/// separator (`://host[:port]`, so the whole authority is literal), or carry,
/// after its first `.`, a domain that [`wildcard_suffix_is_effectively_universal`]
/// accepts as strict, optionally followed by a literal `:port`. The text
/// before that first `.` may be extended to the left by the match, so it never
/// counts: `[a-z]+example\.com` leaves only `com` and is refused, while
/// `pr-[0-9]+\.preview\.example\.com` keeps `preview.example.com`. Anything
/// else — an unbounded suffix set, a variable port, or a public suffix
/// (`[a-z]{2,}\.com`) — is not provable and is classified non-strict. Finite host alternations
/// such as `^https://(?:a|b)\.github\.io$` extract as exact literals and
/// stay strict.
fn origin_regex_host_is_provably_constrained(re: &Regex) -> bool {
    use regex_syntax::hir::literal::{ExtractKind, Extractor};

    let Ok(hir) = regex_syntax::ParserBuilder::new()
        .nest_limit(ORIGIN_REGEX_NEST_LIMIT)
        .build()
        .parse(re.as_str())
    else {
        return false;
    };
    let suffix_proof = |hir: &regex_syntax::hir::Hir| {
        let suffixes = Extractor::new().kind(ExtractKind::Suffix).extract(hir);
        suffixes.literals().is_some_and(|literals| {
            !literals.is_empty()
                && literals.iter().all(|literal| {
                    origin_suffix_literal_pins_host(literal.as_bytes(), literal.is_exact())
                })
        })
    };
    if suffix_proof(&hir) {
        return true;
    }
    // A fixed DNS suffix followed by a variable numeric port
    // (`[a-z]+\.example\.com:[0-9]+`): prove the host without the port.
    if origin_regex_without_trailing_port(&hir).is_some_and(|stripped| suffix_proof(&stripped)) {
        return true;
    }
    // A pattern whose every match STARTS with `scheme://host:` (or is a
    // complete literal origin) also pins the host, whatever follows the port
    // separator, e.g. `^https://app\.example\.com:[0-9]+$`.
    let prefixes = Extractor::new().kind(ExtractKind::Prefix).extract(&hir);
    prefixes.literals().is_some_and(|literals| {
        !literals.is_empty()
            && literals.iter().all(|literal| {
                origin_prefix_literal_pins_host(literal.as_bytes(), literal.is_exact())
            })
    })
}

fn origin_prefix_literal_pins_host(bytes: &[u8], exact: bool) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Some((_, authority)) = text.split_once("://") else {
        return false;
    };
    if exact {
        return !authority.is_empty();
    }
    // Inexact: the complete host must be terminated by the port separator
    // inside the literal, so nothing after it can extend the host. A
    // bracketed IPv6 host ends at `]`; its inner colons are not separators.
    let host_end = if authority.starts_with('[') {
        match authority.find(']') {
            Some(close) => close + 1,
            None => return false,
        }
    } else {
        match authority.find(':') {
            Some(colon) => colon,
            None => return false,
        }
    };
    let (host, rest) = authority.split_at(host_end);
    let host_ok = if let Some(inner) = host.strip_prefix('[') {
        inner
            .strip_suffix(']')
            .is_some_and(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok())
    } else {
        !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    };
    host_ok && rest.starts_with(':')
}

/// `hir` with a trailing variable port removed: `...:[0-9]+` or an optional
/// `(?::[0-9]+)?` group at the end of the top-level concatenation (end
/// anchors kept). Lets the suffix proof see the fixed host before the port.
fn origin_regex_without_trailing_port(
    hir: &regex_syntax::hir::Hir,
) -> Option<regex_syntax::hir::Hir> {
    use regex_syntax::hir::{Hir, HirKind, Literal};

    fn unwrap_capture(hir: &Hir) -> &Hir {
        match hir.kind() {
            HirKind::Capture(capture) => unwrap_capture(&capture.sub),
            _ => hir,
        }
    }
    fn is_ascii_digit_class(hir: &Hir) -> bool {
        match hir.kind() {
            HirKind::Class(regex_syntax::hir::Class::Unicode(class)) => class
                .ranges()
                .iter()
                .all(|range| range.start() >= '0' && range.end() <= '9'),
            HirKind::Class(regex_syntax::hir::Class::Bytes(class)) => class
                .ranges()
                .iter()
                .all(|range| range.start() >= b'0' && range.end() <= b'9'),
            _ => false,
        }
    }
    fn is_digit_run(hir: &Hir) -> bool {
        match unwrap_capture(hir).kind() {
            HirKind::Repetition(rep) => rep.min >= 1 && is_ascii_digit_class(&rep.sub),
            _ => false,
        }
    }
    fn is_optional_port(hir: &Hir) -> bool {
        let HirKind::Repetition(rep) = unwrap_capture(hir).kind() else {
            return false;
        };
        if rep.min != 0 || rep.max != Some(1) {
            return false;
        }
        match unwrap_capture(&rep.sub).kind() {
            HirKind::Concat(parts) => {
                parts.len() == 2
                    && matches!(parts[0].kind(), HirKind::Literal(Literal(bytes)) if &**bytes == b":")
                    && is_digit_run(&parts[1])
            }
            _ => false,
        }
    }

    let HirKind::Concat(items) = hir.kind() else {
        return None;
    };
    let mut items: Vec<Hir> = items.to_vec();
    let mut trailing_looks = Vec::new();
    while items
        .last()
        .is_some_and(|last| matches!(last.kind(), HirKind::Look(_)))
    {
        trailing_looks.push(items.pop()?);
    }
    let last = items.last()?;
    if is_optional_port(last) {
        items.pop();
    } else if is_digit_run(last) {
        items.pop();
        let previous = items.pop()?;
        let HirKind::Literal(Literal(bytes)) = previous.kind() else {
            return None;
        };
        let host_part = bytes.strip_suffix(b":")?;
        if !host_part.is_empty() {
            items.push(Hir::literal(host_part.to_vec()));
        }
    } else {
        return None;
    }
    items.extend(trailing_looks.into_iter().rev());
    Some(Hir::concat(items))
}

fn origin_suffix_literal_pins_host(bytes: &[u8], exact: bool) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    if let Some((_, authority)) = text.split_once("://") {
        // The whole authority is literal: one host (and at most one port).
        return !authority.is_empty();
    }
    if exact {
        // A complete match with no scheme separator is not a host-bearing
        // origin (for example the opaque `null`).
        return false;
    }
    // The match may extend this literal to the left, so its first label is
    // open-ended; everything after the first `.` is fixed and must be a domain
    // that pins a registrable owner.
    let Some((_, rest)) = text.split_once('.') else {
        return false;
    };
    let host = match rest.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        Some(_) => return false,
        None => rest,
    };
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && matches!(Host::parse(host), Ok(Host::Domain(_)))
        && !wildcard_suffix_is_effectively_universal(host)
}

/// A prefix is strict only when it terminates at an origin boundary, i.e. it
/// has the shape `scheme://host:` — a trailing colon after a complete host.
///
/// Request-time prefix matching is an unbounded
/// `origin.starts_with(prefix)` with no origin parse (unlike
/// `WildcardSubdomain`, which goes through [`origin_host`]), so a prefix that
/// stops anywhere inside the authority does not constrain the host at all
/// (issue #4522): a bare `https://app.example.com` also matches
/// `https://app.example.com.evil.net`, `https://app.` matches
/// `https://app.evil.com`, and `https://preview-` matches
/// `https://preview-evil.com`. A `scheme://host:port` prefix is extendable in
/// the same way (`:84` prefix-matches `:8443`). Only the trailing port
/// separator pins the host exactly: any matching origin must continue with
/// `:`, so its host is precisely the prefix's host.
///
/// This is scheme-independent — browser-extension and custom serialized
/// origins are security principals too, not only HTTP(S) — so
/// `chrome-extension://<id>:` behaves the same way.
///
/// Prefix *matching* semantics are unchanged (Istio `StringMatch.prefix` stays
/// faithful); only the breadth classification consumed by the credentials
/// interlock and the strict-policy diagnostic changes.
pub(crate) fn origin_prefix_is_effectively_universal(prefix: &str) -> bool {
    let Some((scheme, authority)) = prefix.split_once("://") else {
        return true;
    };
    if scheme.is_empty() {
        return true;
    }
    let Some(host) = authority.strip_suffix(':') else {
        return true;
    };
    host.is_empty()
        || host.contains(['/', '?', '#', '@', ':'])
        || host.chars().any(|c| c.is_ascii_whitespace())
}

/// A compiled origin regex is effectively universal when it full-matches every
/// probe in at least one scheme group. Bounded: the probe sets are fixed, the
/// engine is finite-automaton based, and this runs once at config construction.
pub(crate) fn origin_regex_is_effectively_universal(re: &Regex) -> bool {
    origin_regex_matches_universality_probes(re) || !origin_regex_host_is_provably_constrained(re)
}

/// The reserved-name probe screen alone: matches `null` or every probe origin
/// of one scheme.
fn origin_regex_matches_universality_probes(re: &Regex) -> bool {
    // `null` represents every opaque origin (for example sandboxed documents
    // and local files), so admitting it with credentials is itself non-strict.
    let matches_all = |probes: &[&str]| probes.iter().all(|origin| re.is_match(origin));
    re.is_match("null")
        || matches_all(ORIGIN_REGEX_HTTPS_UNIVERSALITY_PROBES)
        || matches_all(ORIGIN_REGEX_HTTP_UNIVERSALITY_PROBES)
        || matches_all(ORIGIN_REGEX_CHROME_EXTENSION_UNIVERSALITY_PROBES)
        || matches_all(ORIGIN_REGEX_MOZ_EXTENSION_UNIVERSALITY_PROBES)
}

const CORS_CONFIG_KEYS: &[&str] = &[
    "allowed_origins",
    "allowed_methods",
    "allowed_headers",
    "exposed_headers",
    "allow_credentials",
    "allow_private_network",
    "max_age",
    "preflight_continue",
    "unmatched_preflights",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnmatchedPreflights {
    /// Native direct-plugin behavior: reject an unmatched origin.
    Reject,
    /// Istio `UNSPECIFIED` / `FORWARD`: send an unmatched preflight upstream.
    Forward,
    /// Istio `IGNORE`: answer an unmatched preflight locally without CORS fields.
    Ignore,
}

/// Private per-request aggregate used by a contiguous chain of CORS instances.
///
/// The plugin cache inserts one [`CorsFinalizer`] after the chain. Individual
/// instances stage their decisions here, and the finalizer emits exactly one
/// response policy after every instance has evaluated the request. Keeping the
/// aggregate out of public metadata prevents internal policy details from
/// entering transaction logs.
///
/// `matched_origin` is the AUTHORITATIVE reflected origin (issue #4296). Public
/// `ctx.metadata["cors_origin"]` is a write-only observability mirror and must
/// authorize nothing — later/custom plugins may mutate or delete that key
/// without changing reflection or trailer ownership.
#[derive(Debug, Clone, Default)]
pub(crate) struct CorsRequestState {
    policy_count: usize,
    is_preflight: bool,
    response_allowed: bool,
    /// Authoritative origin to reflect. Independent of public metadata.
    matched_origin: Option<String>,
    all_wildcard: bool,
    allow_credentials: bool,
    allowed_methods: Option<CorsTokenSet>,
    allowed_method_union: Option<CorsTokenSet>,
    allowed_headers: Option<CorsTokenSet>,
    allowed_header_union: Option<CorsTokenSet>,
    exposed_headers: Option<CorsTokenSet>,
    /// Every matching policy opted into Private Network Access (AND).
    allow_private_network: bool,
    /// The preflight carried `Access-Control-Request-Private-Network: true`.
    /// Captured when the CORS chain runs so a later request mutation cannot
    /// change the answer on a forwarded (`preflight_continue`) preflight.
    private_network_requested: bool,
    max_age: Option<Option<u64>>,
    forward_preflight: bool,
    ignore_preflight: bool,
    istio_policy_seen: bool,
    native_policy_seen: bool,
    sanitize_response: bool,
    pub(crate) defer_finalization: bool,
}

impl CorsRequestState {
    fn begin_policy(&mut self, is_preflight: bool) {
        if self.policy_count == 0 {
            self.is_preflight = is_preflight;
            self.response_allowed = true;
            self.all_wildcard = true;
            self.allow_credentials = true;
            self.allow_private_network = true;
        }
        self.policy_count += 1;
    }

    fn stage_matching_policy(&mut self, plugin: &CorsPlugin, is_preflight: bool) {
        self.sanitize_response = true;
        self.all_wildcard &= matches!(&plugin.allowed_origins, AllowedOrigins::Wildcard);
        self.allow_credentials &= plugin.allow_credentials;
        self.allow_private_network &= plugin.allow_private_network;
        intersect_only(&mut self.exposed_headers, &plugin.exposed_headers);
        if is_preflight {
            intersect_values(
                &mut self.allowed_methods,
                &mut self.allowed_method_union,
                &plugin.allowed_methods,
            );
            intersect_values(
                &mut self.allowed_headers,
                &mut self.allowed_header_union,
                &plugin.allowed_headers,
            );
            self.max_age = Some(match self.max_age.take() {
                None => plugin.max_age,
                Some(existing) => match (existing, plugin.max_age) {
                    (Some(left), Some(right)) => Some(left.min(right)),
                    _ => None,
                },
            });
        }
    }
}

/// Intersect without tracking a union (actual-request exposure policy). Uses
/// the wildcard-aware [`CorsTokenSet::combine`], so an uncredentialed
/// `exposed_headers: ["*"]` intersected with an explicit list keeps that list
/// instead of collapsing to nothing.
fn intersect_only(intersection: &mut Option<CorsTokenSet>, values: &CorsTokenSet) {
    *intersection = Some(match intersection.take() {
        None => values.clone(),
        Some(existing) => existing.combine(values, true),
    });
}

fn contains_ascii_case(values: &[String], candidate: &str) -> bool {
    values
        .iter()
        .any(|value| value.eq_ignore_ascii_case(candidate))
}

#[derive(Debug, Clone, Copy)]
enum CorsTokenKind {
    Method,
    /// Preflight request header (`Access-Control-Allow-Headers`). The Fetch
    /// wildcard never covers `Authorization`.
    Header,
    /// Exposed response header (`Access-Control-Expose-Headers`). The Fetch
    /// wildcard covers every name; there is no `Authorization` carve-out on
    /// the response side.
    ResponseHeader,
}

impl CorsTokenKind {
    fn contains(self, values: &[String], candidate: &str) -> bool {
        match self {
            Self::Method => values.iter().any(|value| value == candidate),
            Self::Header | Self::ResponseHeader => contains_ascii_case(values, candidate),
        }
    }

    fn wildcard_covers(self, candidate: &str) -> bool {
        match self {
            Self::Method | Self::ResponseHeader => true,
            Self::Header => !candidate.eq_ignore_ascii_case("authorization"),
        }
    }
}

/// Keep wildcard meaning attached to the originating policy. In particular,
/// dropping credentials during composition must not turn a sibling's literal
/// `*` into permission for every method or header.
#[derive(Debug, Clone)]
struct CorsTokenSet {
    values: Arc<Vec<String>>,
    /// Pre-joined header value (`", "`) when `*` is kept (or absent).
    joined: Option<Arc<str>>,
    /// Pre-joined header value (`", "`) with literal `"*"` filtered out.
    joined_without_star: Option<Arc<str>>,
    kind: CorsTokenKind,
    wildcard: bool,
}

impl CorsTokenSet {
    fn new(values: Vec<String>, kind: CorsTokenKind, allow_credentials: bool) -> Self {
        let wildcard = !allow_credentials && values.iter().any(|value| value == "*");
        let joined = if values.is_empty() {
            None
        } else {
            Some(Arc::<str>::from(values.join(", ")))
        };
        let has_star = values.iter().any(|value| value == "*");
        let joined_without_star = if !has_star {
            joined.clone()
        } else {
            let filtered: Vec<&str> = values
                .iter()
                .map(String::as_str)
                .filter(|value| *value != "*")
                .collect();
            if filtered.is_empty() {
                None
            } else {
                Some(Arc::<str>::from(filtered.join(", ")))
            }
        };
        Self {
            values: Arc::new(values),
            joined,
            joined_without_star,
            kind,
            wildcard,
        }
    }

    fn allows(&self, candidate: &str) -> bool {
        self.kind.contains(&self.values, candidate)
            || (self.wildcard && self.kind.wildcard_covers(candidate))
    }

    fn combine(&self, other: &Self, intersection: bool) -> Self {
        let mut values = Vec::new();
        for value in self.values.iter().chain(other.values.iter()) {
            if (!intersection || (self.allows(value) && other.allows(value)))
                && !self.kind.contains(&values, value)
            {
                values.push(value.clone());
            }
        }
        let wildcard = if intersection {
            self.wildcard && other.wildcard
        } else {
            self.wildcard || other.wildcard
        };
        // Defer serialization for request-time composed sets: the union is used
        // only for membership checks and rejected preflights emit neither list.
        Self {
            values: Arc::new(values),
            joined: None,
            joined_without_star: None,
            kind: self.kind,
            wildcard,
        }
    }

    fn response_value(&self, allow_credentials: bool) -> Option<std::borrow::Cow<'_, str>> {
        if self.values.is_empty() {
            return None;
        }
        if self.wildcard || allow_credentials {
            if let Some(joined) = self.joined.as_deref() {
                return Some(std::borrow::Cow::Borrowed(joined));
            }
            return Some(std::borrow::Cow::Owned(self.values.join(", ")));
        }
        if let Some(joined) = self.joined_without_star.as_deref() {
            return Some(std::borrow::Cow::Borrowed(joined));
        }
        let mut out = String::new();
        for value in self.values.iter().filter(|value| *value != "*") {
            if !out.is_empty() {
                out.push_str(", ");
            }
            out.push_str(value);
        }
        if out.is_empty() {
            None
        } else {
            Some(std::borrow::Cow::Owned(out))
        }
    }
}

fn intersect_values(
    intersection: &mut Option<CorsTokenSet>,
    union: &mut Option<CorsTokenSet>,
    values: &CorsTokenSet,
) {
    match intersection.take() {
        None => *intersection = Some(values.clone()),
        Some(existing) => {
            *union = Some(union.as_ref().unwrap_or(&existing).combine(values, false));
            *intersection = Some(existing.combine(values, true));
        }
    }
}

/// A single origin pattern entry.
#[derive(Debug, Clone)]
enum OriginPattern {
    /// NATIVE exact origin match (case-insensitive) against the canonicalized
    /// origin, e.g. `"https://app.company.com"`. Produced by the plain-string
    /// config form only.
    Exact(String),
    /// Istio `StringMatch.exact` on the request `Origin` header: a LITERAL,
    /// byte-for-byte, case-sensitive comparison with NO canonicalization and NO
    /// wildcard interpretation (issue #3254).
    ///
    /// This variant exists so a source `exact` that merely LOOKS like native
    /// wildcard syntax (`*.example.com`) keeps its upstream literal meaning
    /// instead of being reinterpreted as [`OriginPattern::WildcardSubdomain`],
    /// which would authorize every subdomain the source never matched. It is
    /// also why a non-canonical literal (`https://Example.com:443`) is
    /// preserved verbatim rather than widened to the browser serialization.
    LiteralExact(String),
    /// Wildcard subdomain match, e.g. `"*.company.com"`.
    ///
    /// Stores the suffix to match against (e.g. `".company.com"`).
    /// Matches any origin whose host part ends with the suffix, so
    /// `*.company.com` matches `https://app.company.com` and
    /// `https://deep.sub.company.com` but NOT `https://company.com`.
    WildcardSubdomain(String),
    /// Istio `StringMatch.prefix` on the request `Origin` header: the origin
    /// must START WITH this literal string (case-sensitive, matching Istio's
    /// literal prefix semantics — e.g. `"https://app."` matches
    /// `https://app.company.com`).
    ///
    /// The match is unbounded: it does not stop at an origin boundary, so
    /// `"https://app."` also matches `https://app.evil.com` and
    /// `"https://app.example.com"` also matches
    /// `https://app.example.com.evil.net`. Only a `scheme://host:` prefix pins
    /// the host — see [`origin_prefix_is_effectively_universal`], which is why
    /// every other shape is refused with `allow_credentials` (issue #4522).
    Prefix(String),
    /// Istio `StringMatch.regex` on the request `Origin` header: the compiled
    /// RE2 pattern must FULLY match the entire origin. Compiled once at config
    /// time under the explicit program, DFA, and nesting limits below (no
    /// catastrophic backtracking — the engine is finite-automaton based); an
    /// invalid or over-budget pattern is rejected at config validation, never
    /// panicked on.
    Regex(Regex),
}

/// How allowed origins are configured.
#[derive(Debug)]
enum AllowedOrigins {
    /// Any origin is allowed (`["*"]` or any list containing `"*"`).
    Wildcard,
    /// Only the listed patterns are allowed (exact or wildcard subdomain).
    List(Vec<OriginPattern>),
}

impl AllowedOrigins {
    fn breadth(&self) -> OriginPolicyBreadth {
        match self {
            Self::Wildcard => OriginPolicyBreadth::Wildcard,
            Self::List(patterns) => {
                let mut breadth = OriginPolicyBreadth::Strict;
                for pattern in patterns {
                    match origin_pattern_breadth(pattern) {
                        OriginPolicyBreadth::Wildcard => return OriginPolicyBreadth::Wildcard,
                        OriginPolicyBreadth::EffectivelyUniversal => {
                            breadth = OriginPolicyBreadth::EffectivelyUniversal;
                        }
                        OriginPolicyBreadth::Strict => {}
                    }
                }
                breadth
            }
        }
    }
}

fn origin_pattern_breadth(pattern: &OriginPattern) -> OriginPolicyBreadth {
    let spec = match pattern {
        OriginPattern::Exact(value) | OriginPattern::LiteralExact(value) => {
            OriginMatcherSpec::Exact(value)
        }
        OriginPattern::WildcardSubdomain(suffix) => {
            return if wildcard_suffix_is_effectively_universal(suffix) {
                OriginPolicyBreadth::EffectivelyUniversal
            } else {
                OriginPolicyBreadth::Strict
            };
        }
        OriginPattern::Prefix(prefix) => OriginMatcherSpec::Prefix(prefix),
        OriginPattern::Regex(re) => OriginMatcherSpec::CompiledRegex(re),
    };
    origin_matcher_breadth(spec)
}

/// CORS (Cross-Origin Resource Sharing) plugin.
///
/// Handles preflight OPTIONS requests at the gateway level and injects the
/// appropriate CORS response headers on actual cross-origin requests, so
/// backend services do not need to implement CORS themselves.
pub struct CorsPlugin {
    allowed_origins: AllowedOrigins,
    allowed_methods: CorsTokenSet,
    allowed_headers: CorsTokenSet,
    exposed_headers: CorsTokenSet,
    allow_credentials: bool,
    allow_private_network: bool,
    max_age: Option<u64>,
    preflight_continue: bool,
    unmatched_preflights: UnmatchedPreflights,
}

impl CorsPlugin {
    fn remove_access_control_headers(response_headers: &mut HashMap<String, String>) {
        response_headers.retain(|key, _| {
            !key.as_bytes()
                .get(..ACCESS_CONTROL_HEADER_PREFIX.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(ACCESS_CONTROL_HEADER_PREFIX))
        });
    }

    pub fn new(config: &Value) -> Result<Self, String> {
        let object = config
            .as_object()
            .ok_or_else(|| "cors: configuration must be a JSON object".to_string())?;
        for (key, value) in object {
            if !CORS_CONFIG_KEYS.contains(&key.as_str()) {
                return Err(format!("cors: unknown configuration key {key:?}"));
            }
            if value.is_null() {
                return Err(format!(
                    "cors: `{key}` must not be null; omit the field to use its default"
                ));
            }
        }

        let unmatched_preflights = match object.get("unmatched_preflights") {
            None => UnmatchedPreflights::Reject,
            Some(Value::String(value)) if value == "forward" => UnmatchedPreflights::Forward,
            Some(Value::String(value)) if value == "ignore" => UnmatchedPreflights::Ignore,
            Some(Value::String(value)) => {
                return Err(format!(
                    "cors: `unmatched_preflights` must be `forward` or `ignore`, got: {value:?}"
                ));
            }
            Some(other) => {
                return Err(format!(
                    "cors: `unmatched_preflights` must be a string, got: {other:?}",
                    other = other.to_string()
                ));
            }
        };
        let istio_semantics = unmatched_preflights != UnmatchedPreflights::Reject;
        let allowed_origins = Self::parse_origins(config)?;

        let allowed_methods = Self::parse_string_array(
            config,
            "allowed_methods",
            DEFAULT_ALLOWED_METHODS,
            istio_semantics,
            validate_method,
        )?;
        let allowed_headers = Self::parse_string_array(
            config,
            "allowed_headers",
            DEFAULT_ALLOWED_HEADERS,
            istio_semantics,
            validate_header_name,
        )?;
        let exposed_headers =
            Self::parse_string_array(config, "exposed_headers", &[], true, validate_header_name)?;

        let mut allow_credentials = bool_config(config, "allow_credentials", false)?;
        let allow_private_network = bool_config(config, "allow_private_network", false)?;
        let max_age = match object.get("max_age") {
            Some(value) => Some(u64_value(value, "max_age")?),
            None if istio_semantics => None,
            None => Some(86400),
        };
        let preflight_continue = bool_config(config, "preflight_continue", false)?;
        if istio_semantics && object.contains_key("preflight_continue") {
            return Err(
                "cors: `preflight_continue` cannot be combined with Istio `unmatched_preflights` semantics"
                    .to_string(),
            );
        }

        // Per CORS spec: Access-Control-Allow-Origin: * cannot be used with
        // credentials. Exact wildcard keeps the documented contract: warn and
        // drop credentials rather than refusing the config. Effectively
        // universal non-wildcard matchers are the same security outcome
        // without the Wildcard variant, so they are refused rather than
        // silently weakened (issue #4269).
        let breadth = allowed_origins.breadth();
        if allow_credentials {
            match breadth {
                OriginPolicyBreadth::Wildcard => {
                    warn!(
                        "cors: allow_credentials=true is incompatible with wildcard origins; \
                         credentials will be disabled. Specify explicit origins to use credentials."
                    );
                    allow_credentials = false;
                }
                OriginPolicyBreadth::EffectivelyUniversal => {
                    return Err(
                        "cors: allow_credentials=true is incompatible with an effectively \
                         universal origin matcher (the opaque exact `null` origin, a `*.suffix` \
                         wildcard whose suffix is a single label or a public suffix such as \
                         `*.com` or `*.co.uk`, a prefix \
                         that does not terminate at an origin boundary — only a \
                         `scheme://host:` prefix pins the host, because prefix matching is an \
                         unbounded starts_with — or a regex that admits every origin of a \
                         scheme or every host under a public suffix); specify a host-constraining origin policy to use credentials"
                            .to_string(),
                    );
                }
                OriginPolicyBreadth::Strict => {}
            }
        }

        Ok(Self {
            allowed_origins,
            allowed_methods: CorsTokenSet::new(
                allowed_methods,
                CorsTokenKind::Method,
                allow_credentials,
            ),
            allowed_headers: CorsTokenSet::new(
                allowed_headers,
                CorsTokenKind::Header,
                allow_credentials,
            ),
            exposed_headers: CorsTokenSet::new(
                exposed_headers,
                CorsTokenKind::ResponseHeader,
                allow_credentials,
            ),
            allow_credentials,
            allow_private_network,
            max_age,
            preflight_continue,
            unmatched_preflights,
        })
    }

    /// Whether this instance restricts origins to an explicit allow-list rather
    /// than wildcard `*`, opaque exact `null`, or another effectively universal
    /// matcher. Used by
    /// plugin-cache composition diagnostics. Shares [`origin_matcher_breadth`]
    /// with the credentials interlock and Istio/mesh admission.
    pub fn uses_strict_origin_policy(&self) -> bool {
        self.allowed_origins.breadth() == OriginPolicyBreadth::Strict
    }

    /// Parse the `allowed_origins` config field.
    ///
    /// Supports plain-string forms:
    /// - `["*"]` or any list containing `"*"` → `AllowedOrigins::Wildcard`
    /// - `["https://example.com"]` → exact match
    /// - `["*.company.com"]` → wildcard subdomain (matches any `*.company.com`)
    ///
    /// and Istio `StringMatch`-shaped object forms (so a VirtualService
    /// `corsPolicy` with `exact` / `prefix` / `regex` origin matchers can
    /// project here):
    /// - `[{"exact": "https://example.com"}]` → LITERAL byte-exact match of the
    ///   `Origin` header — NOT the canonicalizing, case-insensitive plain-string
    ///   form, so `{"exact": "*.example.com"}` stays the literal string it is
    ///   upstream instead of becoming native wildcard-subdomain syntax
    /// - `[{"prefix": "https://app."}]` → literal byte-prefix of the `Origin`
    /// - `[{"regex": "https://.*\\.example\\.com"}]` → RE2 full match of the
    ///   `Origin`
    ///
    /// String and object entries can be mixed. An object entry must carry
    /// exactly one of `exact` / `prefix` / `regex`. The list length and every
    /// entry's byte length are bounded ([`MAX_ALLOWED_ORIGIN_ENTRIES`] /
    /// [`MAX_ORIGIN_MATCHER_BYTES`]) with a field-specific error — never a
    /// silent truncation.
    fn parse_origins(config: &Value) -> Result<AllowedOrigins, String> {
        match config.get("allowed_origins") {
            None => Err(
                "cors: `allowed_origins` is required; use an array containing `*` for intentional allow-all"
                    .to_string(),
            ),
            Some(Value::Array(arr)) => {
                if arr.is_empty() {
                    return Err(
                        "cors: `allowed_origins` must contain at least one origin or `*`"
                            .to_string(),
                    );
                }
                validate_origin_matcher_count(arr.len())?;

                let mut patterns = Vec::with_capacity(arr.len());
                let mut wildcard = false;
                for (index, value) in arr.iter().enumerate() {
                    match value {
                        Value::String(_) => {
                            // Safe: matched `Value::String`.
                            let raw_origin = value.as_str().unwrap_or_default();
                            let origin = raw_origin.trim();
                            if origin.is_empty() {
                                return Err(format!(
                                    "`cors.allowed_origins[{index}]`: entries must be non-empty strings"
                                ));
                            }
                            if origin.len() != raw_origin.len() {
                                return Err(format!(
                                    "`cors.allowed_origins[{index}]`: string entries must not have leading or trailing whitespace"
                                ));
                            }
                            if origin == "*" {
                                wildcard = true;
                                continue;
                            }
                            validate_origin_matcher_len("`allowed_origins` string entry", origin)
                                .map_err(|error| {
                                    format!("`cors.allowed_origins[{index}]`: {error}")
                                })?;
                            if origin.starts_with('*') {
                                let suffix = validate_wildcard_origin(origin).map_err(|error| {
                                    format!("`cors.allowed_origins[{index}]`: {error}")
                                })?;
                                patterns.push(OriginPattern::WildcardSubdomain(suffix));
                            } else {
                                let exact = canonicalize_exact_origin(origin).map_err(|error| {
                                    format!("`cors.allowed_origins[{index}]`: {error}")
                                })?;
                                patterns.push(OriginPattern::Exact(exact));
                            }
                        }
                        Value::Object(_) => {
                            match Self::parse_origin_matcher(value).map_err(|error| {
                                format!("`cors.allowed_origins[{index}]`: {error}")
                            })? {
                                Some(pattern) => patterns.push(pattern),
                                None => wildcard = true,
                            }
                        }
                        other => {
                            return Err(format!(
                                "cors: `allowed_origins` entries must be strings or \
                                 {{exact|prefix|regex}} objects, got: {other:?}",
                                other = other.to_string()
                            ));
                        }
                    }
                }

                if wildcard {
                    Ok(AllowedOrigins::Wildcard)
                } else {
                    Ok(AllowedOrigins::List(patterns))
                }
            }
            Some(other) => Err(format!(
                "cors: `allowed_origins` must be an array of strings or \
                 {{exact|prefix|regex}} objects, got: {other:?}",
                other = other.to_string()
            )),
        }
    }

    /// Parse a single Istio `StringMatch`-shaped origin matcher object
    /// (`{"exact": ...}` / `{"prefix": ...}` / `{"regex": ...}`). Exactly one of
    /// the three keys must be present and a non-empty string. The `regex`
    /// pattern is compiled here (config time) under explicit bounds so an
    /// invalid or over-budget pattern is a config error, never a request-path
    /// panic or per-request cost.
    ///
    /// `exact` is LITERAL here (issue #3254) — see
    /// [`OriginPattern::LiteralExact`]. Do not route it through
    /// [`canonicalize_exact_origin`]: that predicate belongs to the native
    /// plain-string form, and applying it to an Istio matcher would both reject
    /// representable literals (`*.example.com`) and widen non-canonical ones to
    /// the browser serialization the source never matched.
    fn parse_origin_matcher(value: &Value) -> Result<Option<OriginPattern>, String> {
        // Istio `StringMatch` contract: EXACTLY ONE recognized key, and nothing
        // else. Reject unknown keys, extra keys, or a non-string value rather
        // than silently coercing — mirrors
        // `config_sources::k8s::string_match_has_exactly_one_supported_operator`
        // used for Istio request matchers. Without this, a malformed config like
        // `{"prefix":"x","regex":123}` would slip through as a bare prefix
        // matcher, dropping the invalid second key.
        const MATCHER_KEYS: [&str; 3] = ["exact", "prefix", "regex"];
        let obj = value.as_object().ok_or_else(|| {
            "cors: `allowed_origins` object matcher must be a JSON object with one of \
             `exact`, `prefix`, or `regex`"
                .to_string()
        })?;
        if obj.len() != 1 || !obj.keys().all(|key| MATCHER_KEYS.contains(&key.as_str())) {
            return Err(
                "cors: `allowed_origins` object matcher must specify exactly one of \
                 `exact`, `prefix`, or `regex` (no extra or unknown keys)"
                    .to_string(),
            );
        }
        let exact = value.get("exact").and_then(Value::as_str);
        let prefix = value.get("prefix").and_then(Value::as_str);
        let regex = value.get("regex").and_then(Value::as_str);

        match (exact, prefix, regex) {
            (Some(exact), None, None) => {
                // Istio explicitly assigns exact `*` allow-all semantics; every
                // OTHER value stays a literal, including one that looks like
                // native wildcard syntax.
                if exact == "*" {
                    return Ok(None);
                }
                validate_literal_exact_origin(exact)?;
                Ok(Some(OriginPattern::LiteralExact(exact.to_string())))
            }
            (None, Some(prefix), None) => {
                // Istio prefix is a literal string prefix of the Origin header;
                // do NOT trim (leading/trailing spaces would change matching)
                // beyond rejecting an all-empty value. An empty prefix would
                // match every origin (an open CORS policy by accident), so it
                // is rejected rather than silently allow-all.
                validate_origin_prefix(prefix)?;
                Ok(Some(OriginPattern::Prefix(prefix.to_string())))
            }
            (None, None, Some(regex)) => {
                Ok(Some(OriginPattern::Regex(compile_origin_regex(regex)?)))
            }
            (None, None, None) => Err(
                "cors: `allowed_origins` object matcher must specify one of \
                 `exact`, `prefix`, or `regex`"
                    .to_string(),
            ),
            _ => Err(
                "cors: `allowed_origins` object matcher must specify exactly one of \
                 `exact`, `prefix`, or `regex`"
                    .to_string(),
            ),
        }
    }

    /// Parse a JSON array of strings with a fallback default.
    fn parse_string_array(
        config: &Value,
        key: &str,
        defaults: &[&str],
        allow_empty: bool,
        validate: fn(&str, &str) -> Result<(), String>,
    ) -> Result<Vec<String>, String> {
        match config.get(key) {
            None => {
                if allow_empty {
                    Ok(Vec::new())
                } else {
                    Ok(defaults.iter().map(|s| (*s).to_string()).collect())
                }
            }
            Some(Value::Array(arr)) => {
                if arr.is_empty() && !allow_empty {
                    return Err(format!("cors: `{key}` must contain at least one value"));
                }
                validate_token_list_count(key, arr.len())?;
                let mut values = Vec::with_capacity(arr.len());
                for value in arr {
                    let value = value.as_str().ok_or_else(|| {
                        format!(
                            "cors: `{key}` entries must be strings, got: {value:?}",
                            value = value.to_string()
                        )
                    })?;
                    let trimmed = value.trim();
                    if trimmed.is_empty() {
                        return Err(format!("cors: `{key}` entries must be non-empty strings"));
                    }
                    if trimmed.len() != value.len() {
                        return Err(format!(
                            "cors: `{key}` entries must not have leading or trailing whitespace"
                        ));
                    }
                    validate(key, value)?;
                    values.push(value.to_string());
                }
                Ok(values)
            }
            Some(other) => Err(format!(
                "cors: `{key}` must be an array of strings, got: {other:?}",
                other = other.to_string()
            )),
        }
    }

    /// Check whether a request origin is allowed.
    ///
    /// For `Exact` patterns (native plain strings): case-insensitive
    /// full-string match against the canonicalized origin.
    /// For `LiteralExact` patterns (Istio `StringMatch.exact`): byte-for-byte
    /// case-sensitive equality with the raw `Origin` header.
    /// For `WildcardSubdomain` patterns: the origin's host portion must end
    /// with the stored suffix (e.g. `.company.com`). This means
    /// `*.company.com` matches `https://app.company.com` but NOT
    /// `https://company.com` (bare domain has no subdomain prefix).
    /// For `Prefix` patterns (Istio `StringMatch.prefix`): the origin must
    /// start with the literal prefix (case-sensitive).
    /// For `Regex` patterns (Istio `StringMatch.regex`): the compiled RE2
    /// pattern must FULLY match the entire origin (same anchoring Ferrum
    /// applies to Istio `StringMatch` regex elsewhere).
    fn is_origin_allowed(&self, origin: &str) -> bool {
        if origin.is_empty() {
            return false;
        }
        match &self.allowed_origins {
            AllowedOrigins::Wildcard => true,
            AllowedOrigins::List(patterns) => patterns.iter().any(|p| match p {
                OriginPattern::Exact(expected) => expected.eq_ignore_ascii_case(origin),
                // Istio `StringMatch.exact`: literal, case-sensitive, no
                // canonicalization. Allocation-free on the hot path.
                OriginPattern::LiteralExact(expected) => expected == origin,
                OriginPattern::WildcardSubdomain(suffix) => origin_host(origin)
                    .is_some_and(|host| ascii_ends_with_ignore_case(host, suffix.as_str())),
                OriginPattern::Prefix(prefix) => origin.starts_with(prefix.as_str()),
                // The compiled pattern is anchored at parse time
                // (`anchor_regex_pattern`), so a full-string match is exactly
                // `is_match` — and it tries every alternation branch, unlike the
                // first unanchored `find`.
                OriginPattern::Regex(re) => re.is_match(origin),
            }),
        }
    }

    fn maybe_finalize_request(&self, ctx: &mut RequestContext) -> PluginResult {
        if ctx.cors_state.defer_finalization {
            PluginResult::Continue
        } else {
            finalize_cors_request(ctx)
        }
    }
}

#[async_trait]
impl Plugin for CorsPlugin {
    fn name(&self) -> &str {
        "cors"
    }

    fn is_authorize_plugin(&self) -> bool {
        false
    }

    fn priority(&self) -> u16 {
        super::priority::CORS
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        crate::plugins::PluginHooks::ON_REQUEST_RECEIVED | crate::plugins::PluginHooks::AFTER_PROXY
    }

    fn supported_protocols(&self) -> &'static [super::ProxyProtocol] {
        // HTTP and gRPC (including gRPC-Web) only. WebSocket upgrades are
        // classified as `HttpFlavor::WebSocket` and do not run this plugin;
        // Cross-Site WebSocket Hijacking (CSWSH) is enforced separately via the
        // per-proxy `allowed_ws_origins` gate in `src/proxy/mod.rs`.
        super::HTTP_GRPC_PROTOCOLS
    }

    fn cors_uses_strict_origin_policy(&self) -> bool {
        self.uses_strict_origin_policy()
    }

    fn answers_cors_preflights(&self) -> bool {
        // `preflight_continue` forwards every preflight to the backend.
        !self.preflight_continue
    }

    async fn on_request_received(&self, ctx: &mut RequestContext) -> PluginResult {
        // Record policy ownership before checking Origin. A participating
        // translated Istio policy owns every Access-Control-* response field
        // even when Origin is absent, preventing a shared-cache replay from
        // widening the gateway policy.
        if self.unmatched_preflights == UnmatchedPreflights::Reject {
            ctx.cors_state.native_policy_seen = true;
        } else {
            ctx.cors_state.istio_policy_seen = true;
        }

        // Only act on requests that include an Origin header
        let Some(origin) = ctx.headers.get("origin") else {
            return PluginResult::Continue;
        };

        // Detect preflight: OPTIONS with Access-Control-Request-Method header
        let is_preflight =
            ctx.method == "OPTIONS" && ctx.headers.contains_key("access-control-request-method");

        ctx.cors_state.begin_policy(is_preflight);
        if is_preflight {
            ctx.cors_state.private_network_requested = ctx
                .headers
                .get("access-control-request-private-network")
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("true"));
        }
        let origin_allowed = self.is_origin_allowed(origin);
        if !is_preflight {
            if !origin_allowed {
                ctx.cors_state.response_allowed = false;
                // Istio/Envoy forwards unmatched actual requests. Ferrum
                // preserves the upstream status/body but removes upstream
                // CORS authorization fields. Native direct-plugin policy
                // retains its historical fail-closed 403.
                if self.unmatched_preflights != UnmatchedPreflights::Reject {
                    return self.maybe_finalize_request(ctx);
                }
                debug!("cors: request rejected for disallowed origin");
                return PluginResult::Reject {
                    status_code: 403,
                    body: serde_json::json!({"error": "CORS origin not allowed"}).to_string(),
                    headers: HashMap::new(),
                };
            }
            ctx.cors_state.stage_matching_policy(self, false);
            record_matched_origin(ctx, origin.clone());
            return self.maybe_finalize_request(ctx);
        }

        // --- Preflight handling ---

        if !origin_allowed {
            ctx.cors_state.response_allowed = false;
            if self.preflight_continue {
                ctx.cors_state.sanitize_response = true;
                ctx.cors_state.forward_preflight = true;
                return self.maybe_finalize_request(ctx);
            }
            match self.unmatched_preflights {
                UnmatchedPreflights::Forward => {
                    ctx.cors_state.forward_preflight = true;
                    return self.maybe_finalize_request(ctx);
                }
                UnmatchedPreflights::Ignore => {
                    ctx.cors_state.ignore_preflight = true;
                    return self.maybe_finalize_request(ctx);
                }
                UnmatchedPreflights::Reject => {}
            }
            debug!("cors: preflight rejected for disallowed origin");
            return PluginResult::Reject {
                status_code: 403,
                body: serde_json::json!({"error": "CORS origin not allowed"}).to_string(),
                headers: HashMap::new(),
            };
        }

        ctx.cors_state.stage_matching_policy(self, true);
        record_matched_origin(ctx, origin.clone());

        // Native backend-handled preflights keep the backend's status/body,
        // but the final response policy is rebuilt from the gateway config.
        if self.preflight_continue {
            ctx.cors_state.forward_preflight = true;
            return self.maybe_finalize_request(ctx);
        }

        // Preserve the native direct-plugin's explicit method rejection.
        // Istio/Envoy instead emits its configured list (possibly empty) and
        // lets the browser decide whether that list authorizes the request.
        if self.unmatched_preflights == UnmatchedPreflights::Reject
            && let Some(requested_method) = ctx.headers.get("access-control-request-method")
        {
            let method_allowed = Method::from_bytes(requested_method.as_bytes()).is_ok()
                && self.allowed_methods.allows(requested_method);
            if !method_allowed {
                ctx.cors_state.response_allowed = false;
                debug!("cors: preflight rejected for disallowed method");
                return cors_reject("CORS method not allowed");
            }
        }

        debug!("cors: preflight approved");
        self.maybe_finalize_request(ctx)
    }

    async fn after_proxy(
        &self,
        ctx: &mut RequestContext,
        _response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        if ctx.cors_state.defer_finalization {
            PluginResult::Continue
        } else {
            finalize_cors_response(ctx, response_headers)
        }
    }

    fn applies_after_proxy_on_reject(&self) -> bool {
        true
    }

    fn owns_deadline_response_header(&self, ctx: &RequestContext, name: &str) -> bool {
        !ctx.cors_state.defer_finalization
            && ctx.cors_state.policy_count > 0
            && ctx.cors_state.response_allowed
            && ctx.cors_state.matched_origin.is_some()
            && name
                .get(.."access-control-".len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("access-control-"))
    }

    /// The CORS response headers are the browser's entire cross-origin
    /// authorization decision. A backend trailer repeating one of them lands
    /// after `after_proxy` and could hand the client a second, contradictory
    /// `Access-Control-Allow-Origin` — and a backend that echoes the identical
    /// value is invisible to observed-mutation reconciliation. Ownership is the
    /// open-ended `access-control-` prefix `remove_access_control_headers`
    /// already strips, plus `vary` for the merge outside that family.
    fn response_trailer_policy(&self) -> super::ResponseTrailerPolicy<'_> {
        super::ResponseTrailerPolicy::NamesAndPrefixes {
            names: &CORS_RESPONSE_POLICY_NAMES,
            prefixes: &CORS_RESPONSE_POLICY_PREFIXES,
        }
    }
}

/// Cache-internal boundary after a contiguous set of CORS instances.
pub(crate) struct CorsFinalizer {
    priority: u16,
}

impl CorsFinalizer {
    pub(crate) fn new(priority: u16) -> Self {
        Self { priority }
    }
}

#[async_trait]
impl Plugin for CorsFinalizer {
    fn name(&self) -> &str {
        CORS_FINALIZER_NAME
    }

    fn is_authorize_plugin(&self) -> bool {
        false
    }

    fn priority(&self) -> u16 {
        self.priority
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        crate::plugins::PluginHooks::ON_REQUEST_RECEIVED | crate::plugins::PluginHooks::AFTER_PROXY
    }

    fn supported_protocols(&self) -> &'static [super::ProxyProtocol] {
        super::HTTP_GRPC_PROTOCOLS
    }

    /// Cache-internal header-policy sentinel: never replaces a response body.
    /// Declare `Never` explicitly — the internal name is absent from the public
    /// built-in inventory, so the trait default would resolve to `Undeclared`
    /// and the shared producer gate would refuse every buffered response
    /// (GHSA-pwcm-6rh8-f2gh).
    fn response_body_production(&self) -> super::ResponseBodyProduction {
        super::ResponseBodyProduction::Never
    }

    /// Cache-internal sentinel: rewrites no request input (issue #6008).
    fn declares_request_input_mutations(&self) -> bool {
        true
    }

    async fn on_request_received(&self, ctx: &mut RequestContext) -> PluginResult {
        finalize_cors_request(ctx)
    }

    async fn after_proxy(
        &self,
        ctx: &mut RequestContext,
        _response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        finalize_cors_response(ctx, response_headers)
    }

    fn applies_after_proxy_on_reject(&self) -> bool {
        true
    }

    fn owns_deadline_response_header(&self, ctx: &RequestContext, name: &str) -> bool {
        ctx.cors_state.policy_count > 0
            && ctx.cors_state.response_allowed
            && ctx.cors_state.matched_origin.is_some()
            && name
                .get(.."access-control-".len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("access-control-"))
    }

    /// Same ownership contract as the per-instance plugin: this finalizer is
    /// the phase that actually writes the deferred CORS response headers, so it
    /// declares the same prefix family plus `vary`.
    fn response_trailer_policy(&self) -> super::ResponseTrailerPolicy<'_> {
        super::ResponseTrailerPolicy::NamesAndPrefixes {
            names: &CORS_RESPONSE_POLICY_NAMES,
            prefixes: &CORS_RESPONSE_POLICY_PREFIXES,
        }
    }
}

fn cors_reject(message: &str) -> PluginResult {
    PluginResult::Reject {
        status_code: 403,
        body: serde_json::json!({"error": message}).to_string(),
        headers: HashMap::new(),
    }
}

fn finalize_cors_request(ctx: &mut RequestContext) -> PluginResult {
    let state = &ctx.cors_state;
    if state.policy_count == 0 {
        return PluginResult::Continue;
    }

    // Requested methods and headers are preflight policy. For multiple
    // policies, reject a preflight value one instance authorizes but the
    // aggregate intersection does not. Actual requests evaluate only the
    // origin/credentials/exposure policy appropriate to that phase; browsers
    // do not repeat Access-Control-Request-* on the actual request.
    if state.policy_count > 1 && state.is_preflight {
        if let Some(requested_method) = ctx.headers.get("access-control-request-method")
            && state
                .allowed_method_union
                .as_ref()
                .is_some_and(|values| values.allows(requested_method))
            && !state
                .allowed_methods
                .as_ref()
                .is_some_and(|values| values.allows(requested_method))
        {
            return cors_reject("CORS method not allowed");
        }
        if let Some(requested_headers) = ctx.headers.get("access-control-request-headers") {
            for requested in requested_headers.split(',').map(str::trim) {
                if !requested.is_empty()
                    && state
                        .allowed_header_union
                        .as_ref()
                        .is_some_and(|values| values.allows(requested))
                    && !state
                        .allowed_headers
                        .as_ref()
                        .is_some_and(|values| values.allows(requested))
                {
                    return cors_reject("CORS header not allowed");
                }
            }
        }
    }

    if !state.is_preflight {
        return PluginResult::Continue;
    }
    if state.ignore_preflight {
        return PluginResult::Reject {
            status_code: 200,
            body: String::new(),
            headers: HashMap::new(),
        };
    }
    if state.forward_preflight {
        return PluginResult::Continue;
    }

    let headers = cors_headers(ctx, true);
    PluginResult::Reject {
        status_code: if state.istio_policy_seen { 200 } else { 204 },
        body: String::new(),
        headers,
    }
}

fn finalize_cors_response(
    ctx: &mut RequestContext,
    response_headers: &mut HashMap<String, String>,
) -> PluginResult {
    let is_rejection_path = ctx
        .metadata
        .get(crate::proxy::REJECTION_RESPONSE_METADATA_KEY)
        .is_some_and(|value| value == "true");

    // A configured gateway CORS policy must remain authoritative even when an
    // Istio policy forwards an unmatched request. Otherwise a permissive
    // backend could re-authorize a disallowed origin with its own CORS fields.
    let should_sanitize = ctx.cors_state.sanitize_response
        || ctx.cors_state.native_policy_seen
        || ctx.cors_state.istio_policy_seen;
    // Synthetic responses belong to translated Istio policy as soon as its
    // request hook participates, including the no-Origin early return where no
    // policy is counted. Native no-Origin short-circuits retain direct-plugin
    // semantics; native requests with an Origin have a counted policy.
    let policy_owns_rejection = ctx.cors_state.policy_count > 0 || ctx.cors_state.istio_policy_seen;
    if should_sanitize && (!is_rejection_path || policy_owns_rejection) {
        CorsPlugin::remove_access_control_headers(response_headers);
    }
    // Origin absence and an unmatched origin select different representations
    // too. Publish the cache selection inputs before either early return.
    if should_sanitize {
        let vary = merge_vary_tokens(
            response_headers.get("vary").map(String::as_str),
            cors_vary_tokens(ctx.cors_state.is_preflight),
        );
        response_headers.insert("vary".to_string(), vary);
    }
    if ctx.cors_state.policy_count == 0 || !ctx.cors_state.response_allowed {
        return PluginResult::Continue;
    }

    // Write CORS headers directly into `response_headers` without allocating a
    // throwaway HashMap or a duplicate `Vary` header (already merged above).
    write_cors_headers_into(ctx, ctx.cors_state.is_preflight, false, response_headers);
    PluginResult::Continue
}

fn record_matched_origin(ctx: &mut RequestContext, origin: String) {
    ctx.cors_state.matched_origin = Some(origin.clone());
    // Observability mirror only — never read back for authorization (issue #4296).
    ctx.metadata.insert("cors_origin".to_string(), origin);
}

fn cors_headers(ctx: &RequestContext, preflight: bool) -> HashMap<String, String> {
    let mut headers = HashMap::with_capacity(if preflight { 8 } else { 4 });
    write_cors_headers_into(ctx, preflight, true, &mut headers);
    headers
}

fn write_cors_headers_into(
    ctx: &RequestContext,
    preflight: bool,
    include_vary: bool,
    headers: &mut HashMap<String, String>,
) {
    let state = &ctx.cors_state;
    let Some(origin) = state.matched_origin.as_ref() else {
        return;
    };

    headers.insert(
        "access-control-allow-origin".to_string(),
        if state.all_wildcard && !state.allow_credentials {
            "*".to_string()
        } else {
            origin.clone()
        },
    );
    if state.allow_credentials {
        headers.insert(
            "access-control-allow-credentials".to_string(),
            "true".to_string(),
        );
    }
    if let Some(exposed) = state
        .exposed_headers
        .as_ref()
        .and_then(|values| values.response_value(state.allow_credentials))
    {
        headers.insert(
            "access-control-expose-headers".to_string(),
            exposed.into_owned(),
        );
    }
    if preflight {
        if let Some(methods) = state
            .allowed_methods
            .as_ref()
            .and_then(|values| values.response_value(state.allow_credentials))
        {
            headers.insert(
                "access-control-allow-methods".to_string(),
                methods.into_owned(),
            );
        }
        if let Some(allowed) = state
            .allowed_headers
            .as_ref()
            .and_then(|values| values.response_value(state.allow_credentials))
        {
            headers.insert(
                "access-control-allow-headers".to_string(),
                allowed.into_owned(),
            );
        }
        if let Some(Some(max_age)) = state.max_age {
            headers.insert("access-control-max-age".to_string(), max_age.to_string());
        }
        // Private Network Access opt-in: only on a preflight that asked for it,
        // and only when every matching policy enabled `allow_private_network`.
        // The backend's own field is always stripped first, so this is the
        // only way the response can carry it.
        if state.allow_private_network && state.private_network_requested {
            headers.insert(
                "access-control-allow-private-network".to_string(),
                "true".to_string(),
            );
        }
    }

    if include_vary {
        headers.insert(
            "vary".to_string(),
            merge_vary_tokens(None, cors_vary_tokens(preflight)),
        );
    }
}

fn cors_vary_tokens(preflight: bool) -> &'static [&'static str] {
    if preflight {
        &[
            "Origin",
            "Access-Control-Request-Method",
            "Access-Control-Request-Headers",
        ]
    } else {
        &["Origin"]
    }
}

fn merge_vary_tokens(existing: Option<&str>, required: &[&str]) -> String {
    let mut merged = existing.unwrap_or_default().trim().to_string();
    if merged.split(',').any(|token| token.trim() == "*") {
        return merged;
    }
    for required in required {
        let present = merged
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case(required));
        if present {
            continue;
        }
        if !merged.is_empty() {
            merged.push_str(", ");
        }
        merged.push_str(required);
    }
    merged
}

/// `pub(crate)` like [`canonicalize_exact_origin`]: the K8s translator's
/// `cors_policy_translatable` and the native/file mesh source's
/// `validate_virtual_service_cors_policies` run the same method/header-name
/// admission the plugin applies at construction, so a policy that passes those
/// boundaries can never fail `CorsPlugin` construction later. Do not fork.
pub(crate) fn validate_method(key: &str, value: &str) -> Result<(), String> {
    validate_token_len(key, value)?;
    Method::from_bytes(value.as_bytes())
        .map(|_| ())
        .map_err(|_| format!("cors: `{key}` contains an invalid HTTP method: {value:?}"))
}

/// Shared bound on how many entries one `allowed_methods` / `allowed_headers` /
/// `exposed_headers` list may carry ([`MAX_CORS_TOKEN_LIST_ENTRIES`]).
/// `pub(crate)` for the same reason as [`validate_method`]: the Istio
/// translator and the native/file mesh validator admit against this exact
/// predicate. Do not fork.
pub(crate) fn validate_token_list_count(key: &str, count: usize) -> Result<(), String> {
    if count > MAX_CORS_TOKEN_LIST_ENTRIES {
        return Err(format!(
            "cors: `{key}` must contain at most {MAX_CORS_TOKEN_LIST_ENTRIES} entries, got: {count}"
        ));
    }
    Ok(())
}

/// Byte bound for one method/header token ([`MAX_CORS_TOKEN_BYTES`]). Applied
/// inside [`validate_method`] and [`validate_header_name`] so every boundary
/// that shares those predicates enforces it. The diagnostic reports only the
/// length, never the supplied value.
fn validate_token_len(key: &str, value: &str) -> Result<(), String> {
    if value.len() > MAX_CORS_TOKEN_BYTES {
        return Err(format!(
            "cors: `{key}` entries must be at most {MAX_CORS_TOKEN_BYTES} bytes (got {} bytes)",
            value.len()
        ));
    }
    Ok(())
}

/// Shared bound on how many `allowed_origins` entries one policy may carry.
/// `pub(crate)` for the same reason as [`validate_method`]: the Istio
/// translator and the native/file mesh validator admit against this exact
/// predicate, so an over-budget list is refused with a field-specific
/// diagnostic at the source boundary instead of failing plugin construction
/// later. Do not fork.
pub(crate) fn validate_origin_matcher_count(count: usize) -> Result<(), String> {
    if count > MAX_ALLOWED_ORIGIN_ENTRIES {
        return Err(format!(
            "cors: `allowed_origins` must contain at most {MAX_ALLOWED_ORIGIN_ENTRIES} entries, got: {count}"
        ));
    }
    Ok(())
}

/// Shared byte bound for one origin matcher value — see
/// [`validate_origin_matcher_count`]. `label` names the offending field so the
/// diagnostic points at the matcher kind that failed.
pub(crate) fn validate_origin_matcher_len(label: &str, value: &str) -> Result<(), String> {
    if value.len() > MAX_ORIGIN_MATCHER_BYTES {
        return Err(format!(
            "cors: {label} exceeds the {MAX_ORIGIN_MATCHER_BYTES}-byte matcher limit (got {} bytes)",
            value.len()
        ));
    }
    Ok(())
}

/// Admission for an Istio `StringMatch.exact` origin matcher (issue #3254).
///
/// LITERAL semantics: the value is preserved byte-for-byte and compared
/// case-sensitively against the raw `Origin` header, so no canonicalization,
/// whitespace trimming, or wildcard interpretation is applied — that is exactly
/// what keeps `*.example.com` from being widened into the native
/// wildcard-subdomain matcher. Only genuinely unusable values are refused: an
/// empty or whitespace-only matcher (it can never equal a real `Origin`, so it
/// is a config mistake, not a policy) and an over-budget one.
///
/// Callers handle Istio's documented allow-all `*` BEFORE this gate.
pub(crate) fn validate_literal_exact_origin(value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(
            "cors: `allowed_origins` exact matcher must be a non-empty, non-whitespace string"
                .to_string(),
        );
    }
    validate_origin_matcher_len("`allowed_origins` exact matcher", value)
}

/// Admission for an Istio `StringMatch.prefix` origin matcher — see
/// [`validate_literal_exact_origin`]. An EMPTY prefix would match every origin
/// (an accidental open CORS policy), so it is refused rather than allowed.
/// Breadth (whether a non-empty prefix is still effectively universal) is
/// classified separately by [`origin_prefix_is_effectively_universal`] so the
/// credentials interlock and Istio/mesh admission share one predicate.
pub(crate) fn validate_origin_prefix(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(
            "cors: `allowed_origins` prefix matcher must be a non-empty string \
             (an empty prefix would match every origin)"
                .to_string(),
        );
    }
    validate_origin_matcher_len("`allowed_origins` prefix matcher", value)
}

/// Compile one Istio `StringMatch.regex` origin matcher under the explicit
/// bounds of issue #3253. Shared admission gate — see
/// [`validate_origin_matcher_count`].
///
/// Istio `StringMatch.regex` is a FULL match. The pattern is anchored at
/// compile time (the shared Ferrum convention for Istio-style regex, which also
/// strips a redundant leading `^` / trailing `$`) so matching is exactly
/// `is_match` — checking only the first unanchored `find` would reject an
/// Origin that a LATER alternation branch fully matches (e.g.
/// `https://app|https://app\.example\.com` against `https://app.example.com`,
/// where `find` returns the shorter `https://app`).
///
/// Compilation happens ONCE on the config construction/reload path, never per
/// request. The regex crate is finite-automaton based, so a hostile pattern
/// cannot trigger catastrophic backtracking, but size/complexity are still
/// bounded EXPLICITLY rather than inherited: pattern bytes
/// ([`MAX_ORIGIN_MATCHER_BYTES`]), compiled program size
/// ([`ORIGIN_REGEX_SIZE_LIMIT`]), lazy-DFA cache
/// ([`ORIGIN_REGEX_DFA_SIZE_LIMIT`]), and AST nesting
/// ([`ORIGIN_REGEX_NEST_LIMIT`]). Anything that fails is a config error with a
/// field-specific message — never a dropped or approximated matcher.
pub(crate) fn compile_origin_regex(pattern: &str) -> Result<Regex, String> {
    if pattern.is_empty() {
        return Err("cors: `allowed_origins` regex matcher must be a non-empty string".to_string());
    }
    validate_origin_matcher_len("`allowed_origins` regex matcher", pattern)?;
    let anchored = crate::config::types::anchor_regex_pattern(pattern);
    crate::config::config_pattern::ConfigPattern::new(&anchored)
        .size_limit(ORIGIN_REGEX_SIZE_LIMIT)
        .dfa_size_limit(ORIGIN_REGEX_DFA_SIZE_LIMIT)
        .nest_limit(ORIGIN_REGEX_NEST_LIMIT)
        .compile()
        .map_err(|_| {
            format!(
                "cors: `allowed_origins` regex matcher is invalid or exceeds the \
                 configured complexity bounds (size limit {ORIGIN_REGEX_SIZE_LIMIT} bytes, \
                 DFA limit {ORIGIN_REGEX_DFA_SIZE_LIMIT} bytes, nest limit \
                 {ORIGIN_REGEX_NEST_LIMIT})"
            )
        })
}

/// Shared admission gate — see [`validate_method`].
pub(crate) fn validate_header_name(key: &str, value: &str) -> Result<(), String> {
    validate_token_len(key, value)?;
    HeaderName::from_bytes(value.as_bytes())
        .map(|_| ())
        .map_err(|_| format!("cors: `{key}` contains an invalid HTTP header name: {value:?}"))
}

fn validate_wildcard_origin(origin: &str) -> Result<String, String> {
    let Some(suffix) = origin.strip_prefix("*.") else {
        return Err(format!(
            "cors: wildcard origins must use the `*.example.com` form, got: {origin:?}"
        ));
    };
    if suffix.is_empty()
        || suffix.contains(['*', '/', '\\', ':', '?', '#', '@', '%'])
        || suffix.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!(
            "cors: wildcard origin must be a hostname suffix without URL delimiters, percent-encoding, or whitespace: {origin:?}"
        ));
    }
    // WHATWG host parsing applies IDNA once on the cold path, matching the
    // ASCII hostname that browsers serialize in Origin. A suffix is a DNS
    // hostname, never an IP literal; validate labels after normalization.
    let Ok(Host::Domain(domain)) = Host::parse(suffix) else {
        return Err(format!(
            "cors: wildcard origin must contain a valid DNS hostname suffix: {origin:?}"
        ));
    };
    let hostname = domain.strip_suffix('.').unwrap_or(&domain);
    if hostname.len() > 253
        || hostname.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(format!(
            "cors: wildcard origin must contain valid DNS hostname labels: {origin:?}"
        ));
    }
    Ok(format!(".{domain}"))
}

/// Validate and canonicalize an exact origin on the config/reload path.
/// Request matching remains an allocation-free ASCII comparison against this
/// browser-serialized form; no request-time URL parse is introduced.
/// `pub(crate)` because this is the shared admission gate for the K8s Istio
/// translator and native/file mesh validation as well as direct plugin
/// configuration. It governs the NATIVE plain-string form ONLY: Istio
/// `StringMatch.exact` matchers are literal and go through
/// [`validate_literal_exact_origin`] instead, because canonicalizing them would
/// widen the source matcher to the browser serialization it never matched. Do
/// not fork this predicate and do not re-apply it to literal matchers.
pub(crate) fn canonicalize_exact_origin(origin: &str) -> Result<String, String> {
    if origin.contains(char::is_whitespace) {
        return Err(format!(
            "cors: origin must not contain whitespace: {origin:?}"
        ));
    }

    // `url::Url` applies the WHATWG path normalizer while parsing. Inspect the
    // raw bytes first so `/foo/..`, encoded dot segments such as `/%2e%2e`, or
    // backslash path separators cannot collapse to `/` and then be serialized
    // as permission for the whole origin. An empty authority is left for the
    // hostname-specific diagnostic below.
    if let Some((authority, post_authority)) = split_raw_authority(origin)
        && !authority.is_empty()
        && !post_authority.is_empty()
    {
        return Err(format!(
            "cors: origin must be scheme://host[:port] without path, query, or fragment: {origin:?}"
        ));
    }

    let url = Url::parse(origin)
        .map_err(|_| format!("cors: invalid origin URL in `allowed_origins`: {origin:?}"))?;
    match url.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(format!(
                "cors: origin scheme must be http or https, got: {scheme:?}"
            ));
        }
    }
    if !has_non_empty_authority(origin) || url.host_str().is_none() {
        return Err(format!("cors: origin must include a hostname: {origin:?}"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!(
            "cors: origin must not include credentials: {origin:?}"
        ));
    }
    if url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
        || origin.ends_with('/')
    {
        return Err(format!(
            "cors: origin must be scheme://host[:port] without path, query, or fragment: {origin:?}"
        ));
    }
    Ok(url.origin().ascii_serialization())
}

fn has_non_empty_authority(origin: &str) -> bool {
    split_raw_authority(origin).is_some_and(|(authority, _)| !authority.is_empty())
}

fn split_raw_authority(origin: &str) -> Option<(&str, &str)> {
    let (_, after_scheme) = origin.split_once(':')?;
    let authority_and_path = after_scheme.strip_prefix("//")?;
    let authority_end = authority_and_path
        .find(['/', '\\', '?', '#'])
        .unwrap_or(authority_and_path.len());

    Some(authority_and_path.split_at(authority_end))
}

/// `null` values are refused up front in [`CorsPlugin::new`], so an absent key
/// is the only way to select `default`.
fn bool_config(config: &Value, key: &str, default: bool) -> Result<bool, String> {
    match config.get(key) {
        None => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(other) => Err(format!(
            "cors: `{key}` must be a boolean, got: {other:?}",
            other = other.to_string()
        )),
    }
}

fn u64_value(value: &Value, key: &str) -> Result<u64, String> {
    match value {
        Value::Number(value) => value
            .as_u64()
            .ok_or_else(|| format!("cors: `{key}` must be a non-negative integer")),
        other => Err(format!(
            "cors: `{key}` must be a non-negative integer, got: {other:?}",
            other = other.to_string()
        )),
    }
}

fn origin_host(origin: &str) -> Option<&str> {
    let (scheme, rest) = origin.split_once("://")?;
    // Enforce the same http(s) scheme allow-list that `canonicalize_exact_origin`
    // applies to exact origins, so wildcard-subdomain matching is not looser
    // than exact matching. Without this, an Origin like `ftp://app.company.com`
    // would satisfy a `*.company.com` rule and be reflected into
    // Access-Control-Allow-Origin. (Finding #51.)
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    if rest.starts_with('[')
        || rest.contains('@')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains(char::is_whitespace)
    {
        return None;
    }
    if rest.contains('/') {
        return None;
    }
    let (host, port) = match rest.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (rest, None),
    };
    if host.is_empty()
        || host.contains(':')
        || host.contains("..")
        || port.is_some_and(|port| port.parse::<u16>().is_err())
    {
        return None;
    }
    Some(host)
}

fn ascii_ends_with_ignore_case(value: &str, suffix: &str) -> bool {
    let value = value.as_bytes();
    let suffix = suffix.as_bytes();
    if suffix.len() > value.len() {
        return false;
    }
    value[value.len() - suffix.len()..]
        .iter()
        .zip(suffix.iter())
        .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

#[cfg(test)]
mod psl_ancestor_index_tests {
    use super::psl_ancestors::PSL_SUFFIX_ANCESTORS;

    #[test]
    fn ancestor_index_is_sorted_lowercase_ascii_and_not_itself_a_suffix() {
        assert!(
            PSL_SUFFIX_ANCESTORS
                .windows(2)
                .all(|pair| pair[0] < pair[1]),
            "index must be strictly sorted for binary search"
        );
        for domain in PSL_SUFFIX_ANCESTORS {
            assert!(
                domain.bytes().all(|b| b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || b == b'-'
                    || b == b'.'),
                "{domain}"
            );
            assert_ne!(
                psl::suffix_str(domain),
                Some(*domain),
                "{domain} is itself a public suffix; regenerate the index"
            );
        }
    }
}
