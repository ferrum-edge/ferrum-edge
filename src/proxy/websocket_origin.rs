//! Cross-Site WebSocket Hijacking origin check (RFC 6455 section 10.2).
//!
//! `Proxy.allowed_ws_origins` entries are normalized once, when the route table
//! is built, so an upgrade parses at most its own `Origin`.

use std::collections::{HashMap, HashSet};

use crate::config::types::Proxy;

/// The normalized `allowed_ws_origins` of one proxy.
pub struct CompiledWebSocketOrigins {
    /// The exact list `normalized` was built from.
    source: Box<[String]>,
    normalized: HashSet<String>,
}

impl CompiledWebSocketOrigins {
    pub fn new(allowed_origins: &[String]) -> Self {
        Self {
            source: allowed_origins.into(),
            normalized: allowed_origins
                .iter()
                .filter(|allowed| !is_opaque_origin(allowed))
                .filter_map(|allowed| normalized_websocket_origin(allowed))
                .collect(),
        }
    }
}

/// Compiled origin lists by proxy namespace, then id. Holds only proxies that
/// restrict origins.
#[derive(Default)]
pub(crate) struct WebSocketOriginIndex {
    by_namespace: HashMap<String, HashMap<String, CompiledWebSocketOrigins>>,
}

impl WebSocketOriginIndex {
    pub(crate) fn build(proxies: &[Proxy]) -> Self {
        let mut index = Self::default();
        for proxy in proxies {
            if !proxy.allowed_ws_origins.is_empty() {
                index
                    .by_namespace
                    .entry(proxy.namespace.clone())
                    .or_default()
                    .insert(
                        proxy.id.clone(),
                        CompiledWebSocketOrigins::new(&proxy.allowed_ws_origins),
                    );
            }
        }
        index
    }

    pub(crate) fn allows(&self, proxy: &Proxy, origin: &str) -> bool {
        let compiled = self
            .by_namespace
            .get(proxy.namespace.as_str())
            .and_then(|by_id| by_id.get(proxy.id.as_str()));
        websocket_origin_allowed_with(
            &proxy.allowed_ws_origins,
            compiled,
            origin,
            normalized_websocket_origin,
        )
    }
}

/// Whether `origin` matches an entry of `allowed_origins`, without a compiled
/// list.
pub fn websocket_origin_allowed(allowed_origins: &[String], origin: &str) -> bool {
    websocket_origin_allowed_with(allowed_origins, None, origin, normalized_websocket_origin)
}

/// The one origin decision. `allowed_origins` is always the authority:
/// `compiled` only saves normalizing its entries, and is used only when it was
/// built from an equal list. A proxy this request reshaped, or one from another
/// configuration generation, can therefore never be judged by a stale list.
///
/// `normalize` is [`normalized_websocket_origin`]; it is a parameter so a test
/// can count the parses.
#[doc(hidden)]
pub fn websocket_origin_allowed_with(
    allowed_origins: &[String],
    compiled: Option<&CompiledWebSocketOrigins>,
    origin: &str,
    mut normalize: impl FnMut(&str) -> Option<String>,
) -> bool {
    if allowed_origins
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(origin) && !is_opaque_origin(allowed))
    {
        return true;
    }
    let Some(origin) = normalize(origin) else {
        return false;
    };
    match compiled.filter(|compiled| *compiled.source == *allowed_origins) {
        Some(compiled) => compiled.normalized.contains(&origin),
        None => allowed_origins
            .iter()
            .filter(|allowed| !is_opaque_origin(allowed))
            .any(|allowed| normalize(allowed).is_some_and(|allowed| allowed == origin)),
    }
}

/// Opaque origins from unrelated sandboxed and local documents all serialize
/// as `null`, so treating it as a trusted literal would defeat CSWSH isolation.
/// Keep this runtime guard for configurations loaded through legacy paths that
/// warn instead of applying admission validation.
fn is_opaque_origin(allowed: &str) -> bool {
    allowed.trim().eq_ignore_ascii_case("null")
}

/// The lowercase `scheme://host[:port]` form of `raw`, without a default port.
#[doc(hidden)]
pub fn normalized_websocket_origin(raw: &str) -> Option<String> {
    let parsed = url::Url::parse(raw).ok()?;
    if parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some() {
        return None;
    }
    // RFC 6454 serialized origins are scheme://host[:port] and never carry
    // userinfo. Fail closed on credentials so an Origin like
    // `https://attacker@good.example` is not normalized down to the
    // allow-listed `https://good.example` and waved through admission.
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let default_port = match parsed.scheme() {
        "http" | "ws" => 80,
        "https" | "wss" => 443,
        _ => return None,
    };
    let host = parsed.host_str()?;

    let mut normalized = String::with_capacity(raw.len());
    normalized.push_str(&parsed.scheme().to_ascii_lowercase());
    normalized.push_str("://");
    if host.contains(':') && !host.starts_with('[') {
        normalized.push('[');
        normalized.push_str(&host.to_ascii_lowercase());
        normalized.push(']');
    } else {
        normalized.push_str(&host.to_ascii_lowercase());
    }
    if let Some(port) = parsed.port()
        && port != default_port
    {
        normalized.push(':');
        normalized.push_str(&port.to_string());
    }
    Some(normalized)
}
