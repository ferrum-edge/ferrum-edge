//! Native Opsgenie Alert API v2 notification channel.
//!
//! Creates alerts via `POST <base>/v2/alerts` on Trigger/Info notifications and
//! closes alerts via
//! `POST <base>/v2/alerts/{alias}/close?identifierType=alias` on Resolve
//! notifications, authenticated with `Authorization: GenieKey <api_key>`.
//!
//! Defaults to `https://api.opsgenie.com` (US) or `https://api.eu.opsgenie.com`
//! (EU), with an optional `api_url` / `api_url_env` base-URL override.

use std::fmt;
use std::sync::Arc;

use http::header::{AUTHORIZATION, HeaderValue};
use serde_json::{Map, Value, json};
use url::Url;

use crate::plugins::utils::http_client::PluginHttpClient;

use super::super::notification::{EventAction, Notification};
use super::super::outcome::{DeliveryAttempt, FailureClass};
use super::{
    EnvVarLookup, dispatch_json_request_classified, hash_correlation_key,
    normalize_correlation_key, redacted_endpoint_url, resolve_exclusive_string_with_lookup,
    take_optional_nonempty_string, truncate_chars, validate_native_api_url,
};

pub const OPSGENIE_US_API_URL: &str = "https://api.opsgenie.com";
pub const OPSGENIE_EU_API_URL: &str = "https://api.eu.opsgenie.com";

/// Opsgenie Alert API v2 field bounds.
const OPSGENIE_MESSAGE_MAX_CHARS: usize = 130;
const OPSGENIE_ALIAS_MAX_CHARS: usize = 512;
const OPSGENIE_DESCRIPTION_MAX_CHARS: usize = 15_000;
const OPSGENIE_SOURCE_MAX_CHARS: usize = 100;
const OPSGENIE_ENTITY_MAX_CHARS: usize = 512;
const OPSGENIE_NOTE_MAX_CHARS: usize = 25_000;
const OPSGENIE_MAX_TAGS: usize = 20;
const OPSGENIE_TAG_MAX_CHARS: usize = 50;
/// Conservative cap on the serialized `details` JSON object (Opsgenie hard
/// limit is 8000 characters).
const OPSGENIE_DETAILS_MAX_BYTES: usize = 7_500;
const OPSGENIE_DETAIL_VALUE_MAX_CHARS: usize = 512;

pub const OPSGENIE_CHANNEL_KEYS: &[&str] = &[
    "type",
    "api_key",
    "api_key_env",
    "region",
    "api_url",
    "api_url_env",
    "source",
    "entity",
    "tags",
    "priority",
];

#[derive(Clone)]
pub struct OpsgenieChannel {
    name: Arc<str>,
    auth_header: HeaderValue,
    base_url: Arc<str>,
    source: Option<Arc<str>>,
    entity: Option<Arc<str>>,
    tags: Vec<Arc<str>>,
    priority: Option<&'static str>,
}

impl fmt::Debug for OpsgenieChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpsgenieChannel")
            .field("name", &self.name)
            .field("api_key", &"[REDACTED]")
            .field("base_url", &redacted_endpoint_url(&self.base_url))
            .field("source", &self.source)
            .field("entity", &self.entity)
            .field("tags", &self.tags)
            .field("priority", &self.priority)
            .finish()
    }
}

#[allow(dead_code)] // Accessors and direct dispatch are part of the reusable channel surface.
impl OpsgenieChannel {
    pub fn new(name: &str, value: &Value) -> Result<Self, String> {
        Self::new_with_env_lookup(name, value, &|env_name| std::env::var(env_name))
    }

    pub fn new_with_env_lookup(
        name: &str,
        value: &Value,
        env_lookup: EnvVarLookup<'_>,
    ) -> Result<Self, String> {
        let api_key = resolve_exclusive_string_with_lookup(
            value,
            "api_key",
            "api_key_env",
            name,
            env_lookup,
        )?
        .ok_or_else(|| {
            format!("channel {name:?} (opsgenie): `api_key` or `api_key_env` is required")
        })?;

        if !api_key.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
            return Err(format!(
                "channel {name:?} (opsgenie): `api_key` must contain only printable ASCII characters without whitespace or control characters"
            ));
        }

        let mut auth_header = crate::util::http_headers::header_value_from_text(&format!("GenieKey {api_key}")).map_err(
            |_| {
                format!(
                    "channel {name:?} (opsgenie): `api_key` cannot be encoded as an HTTP Authorization header"
                )
            },
        )?;
        auth_header.set_sensitive(true);

        let region_url = match value.get("region") {
            Some(v) => match v.as_str() {
                Some("us") => OPSGENIE_US_API_URL,
                Some("eu") => OPSGENIE_EU_API_URL,
                Some(other) => {
                    return Err(format!(
                        "channel {name:?} (opsgenie): invalid `region` {other:?} (expected \"us\" or \"eu\")"
                    ));
                }
                None => {
                    return Err(format!(
                        "channel {name:?} (opsgenie): `region` must be a string"
                    ));
                }
            },
            None => OPSGENIE_US_API_URL,
        };

        let base_url = match resolve_exclusive_string_with_lookup(
            value,
            "api_url",
            "api_url_env",
            name,
            env_lookup,
        )? {
            Some(custom) => {
                validate_native_api_url(&custom, name, "opsgenie", "api_url")?;
                let parsed = Url::parse(&custom).map_err(|_| {
                    format!("channel {name:?} (opsgenie): invalid `api_url`: invalid URL")
                })?;
                if parsed.query().is_some() || parsed.fragment().is_some() {
                    return Err(format!(
                        "channel {name:?} (opsgenie): `api_url` must be a base URL without query string or fragment"
                    ));
                }
                custom.trim_end_matches('/').to_string()
            }
            None => region_url.to_string(),
        };

        let source = take_optional_nonempty_string(value, "source", name, "opsgenie")?;
        let entity = take_optional_nonempty_string(value, "entity", name, "opsgenie")?;

        let mut tags: Vec<Arc<str>> = Vec::new();
        if let Some(tags_val) = value.get("tags") {
            let arr = tags_val.as_array().ok_or_else(|| {
                format!("channel {name:?} (opsgenie): `tags` must be an array of strings")
            })?;
            if arr.len() > OPSGENIE_MAX_TAGS {
                return Err(format!(
                    "channel {name:?} (opsgenie): `tags` must contain at most {OPSGENIE_MAX_TAGS} items"
                ));
            }
            for (idx, item) in arr.iter().enumerate() {
                let s = item.as_str().ok_or_else(|| {
                    format!("channel {name:?} (opsgenie): `tags[{idx}]` must be a string")
                })?;
                if s.is_empty() {
                    return Err(format!(
                        "channel {name:?} (opsgenie): `tags[{idx}]` must not be empty"
                    ));
                }
                if s.chars().count() > OPSGENIE_TAG_MAX_CHARS {
                    return Err(format!(
                        "channel {name:?} (opsgenie): `tags[{idx}]` must be at most {OPSGENIE_TAG_MAX_CHARS} characters"
                    ));
                }
                tags.push(Arc::from(s));
            }
        }

        let priority = match value.get("priority") {
            Some(v) => match v.as_str() {
                Some("P1") => Some("P1"),
                Some("P2") => Some("P2"),
                Some("P3") => Some("P3"),
                Some("P4") => Some("P4"),
                Some("P5") => Some("P5"),
                Some(other) => {
                    return Err(format!(
                        "channel {name:?} (opsgenie): invalid `priority` {other:?} (expected one of: P1, P2, P3, P4, P5)"
                    ));
                }
                None => {
                    return Err(format!(
                        "channel {name:?} (opsgenie): `priority` must be a string"
                    ));
                }
            },
            None => None,
        };

        Ok(Self {
            name: Arc::from(name),
            auth_header,
            base_url: Arc::from(base_url),
            source: source.map(Arc::from),
            entity: entity.map(Arc::from),
            tags,
            priority,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Build the `(url, payload)` pair for an Opsgenie Alert API v2 call.
    ///
    /// Trigger/Info notifications target `POST <base>/v2/alerts`; Resolve
    /// notifications target `POST <base>/v2/alerts/{alias}/close?identifierType=alias`
    /// and require a non-empty `Notification::dedup_key`.
    pub fn build_request(&self, n: &Notification) -> Result<(String, Value), String> {
        let alias = n
            .dedup_key
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(normalize_opsgenie_alias);

        let source_raw = self
            .source
            .as_deref()
            .or_else(|| n.source.as_deref().filter(|s| !s.is_empty()))
            .unwrap_or("ferrum-edge");
        let source = truncate_chars(source_raw, OPSGENIE_SOURCE_MAX_CHARS);

        if n.event_action == EventAction::Resolve {
            let Some(alias) = alias else {
                return Err(format!(
                    "opsgenie channel {:?}: resolve notification requires a non-empty `dedup_key`",
                    self.name
                ));
            };
            let encoded_alias = percent_encode_path_segment(&alias);
            let url = format!(
                "{}/v2/alerts/{encoded_alias}/close?identifierType=alias",
                self.base_url
            );
            let mut body = Map::new();
            body.insert("source".to_string(), json!(source));
            let note_raw = if !n.body.is_empty() {
                Some(n.body.as_str())
            } else if !n.title.is_empty() {
                Some(n.title.as_str())
            } else {
                None
            };
            if let Some(note) = note_raw {
                body.insert(
                    "note".to_string(),
                    json!(truncate_chars(note, OPSGENIE_NOTE_MAX_CHARS)),
                );
            }
            return Ok((url, Value::Object(body)));
        }

        let url = format!("{}/v2/alerts", self.base_url);
        let message_raw = if !n.title.is_empty() {
            n.title.as_str()
        } else if !n.body.is_empty() {
            n.body.as_str()
        } else {
            "Ferrum Edge alert"
        };
        let message = truncate_chars(message_raw, OPSGENIE_MESSAGE_MAX_CHARS);
        let priority = self
            .priority
            .unwrap_or_else(|| n.severity.opsgenie_priority());

        let mut body = Map::new();
        body.insert("message".to_string(), json!(message));
        if let Some(alias) = alias {
            body.insert("alias".to_string(), json!(alias));
        }
        if !n.body.is_empty() {
            body.insert(
                "description".to_string(),
                json!(truncate_chars(&n.body, OPSGENIE_DESCRIPTION_MAX_CHARS)),
            );
        }
        body.insert("priority".to_string(), json!(priority));
        body.insert("source".to_string(), json!(source));
        if let Some(entity) = self
            .entity
            .as_deref()
            .or_else(|| n.subject_id.as_deref().filter(|s| !s.is_empty()))
        {
            body.insert(
                "entity".to_string(),
                json!(truncate_chars(entity, OPSGENIE_ENTITY_MAX_CHARS)),
            );
        }
        if !self.tags.is_empty() {
            let tags: Vec<&str> = self.tags.iter().map(Arc::as_ref).collect();
            body.insert("tags".to_string(), json!(tags));
        }

        let details = build_bounded_details(n);
        if !details.is_empty() {
            body.insert("details".to_string(), Value::Object(details));
        }

        Ok((url, Value::Object(body)))
    }

    pub async fn dispatch_classified(
        &self,
        notification: &Notification,
        http: &PluginHttpClient,
    ) -> DeliveryAttempt {
        let (url, payload) = match self.build_request(notification) {
            Ok(pair) => pair,
            Err(message) => return DeliveryAttempt::failed(FailureClass::Permanent, message),
        };
        let headers = [(AUTHORIZATION, self.auth_header.clone())];
        dispatch_json_request_classified(
            &url,
            "opsgenie",
            "notification_opsgenie",
            &payload,
            &headers,
            http,
        )
        .await
    }

    pub async fn dispatch(
        &self,
        notification: &Notification,
        http: &PluginHttpClient,
    ) -> Result<(), String> {
        match self.dispatch_classified(notification, http).await {
            DeliveryAttempt::Success => Ok(()),
            DeliveryAttempt::Failed { message, .. } => Err(message),
        }
    }
}

/// Build an Opsgenie `details` object (flat `string -> string` map) bounded so
/// its serialized JSON stays within Opsgenie's 8000-character limit.
fn build_bounded_details(n: &Notification) -> Map<String, Value> {
    let mut details = Map::new();
    let mut used_bytes: usize = 2; // `{}`

    let mut try_insert = |key: &str, raw_val: &str| {
        if key.is_empty() || details.contains_key(key) {
            return;
        }
        let val = truncate_chars(raw_val, OPSGENIE_DETAIL_VALUE_MAX_CHARS);
        let key_json_len = serde_json::to_string(key).map_or(key.len() + 2, |s| s.len());
        let val_json_len = serde_json::to_string(&val).map_or(val.len() + 2, |s| s.len());
        // `,"key":"val"` overhead: colon + optional comma.
        let entry_bytes = key_json_len + val_json_len + 2;
        if used_bytes + entry_bytes > OPSGENIE_DETAILS_MAX_BYTES {
            return;
        }
        used_bytes += entry_bytes;
        details.insert(key.to_string(), Value::String(val));
    };

    try_insert("ferrum_severity", n.severity.as_str());
    try_insert("event_action", n.event_action.as_str());
    let fired_at = n.fired_at.to_rfc3339();
    try_insert("fired_at", &fired_at);
    if let Some(ns) = n.namespace.as_deref().filter(|s| !s.is_empty()) {
        try_insert("namespace", ns);
    }
    if let Some(subj) = n.subject_id.as_deref().filter(|s| !s.is_empty()) {
        try_insert("subject_id", subj);
    }
    for field in &n.fields {
        try_insert(&field.name, &field.value);
    }

    details
}

/// Normalize an Opsgenie alert alias identically for both Trigger and Resolve.
///
/// Standalone `.` and `..` segments are deterministically hashed so the URL
/// parser used on Resolve (`POST /v2/alerts/{alias}/close?identifierType=alias`)
/// cannot normalize them as dot-segments and rewrite the request path.
fn normalize_opsgenie_alias(raw: &str) -> String {
    if raw == "." || raw == ".." {
        return hash_correlation_key(raw, "og1");
    }
    normalize_correlation_key(raw, OPSGENIE_ALIAS_MAX_CHARS, "og1")
}

/// Percent-encode a string for safe interpolation as a single RFC 3986 URL path
/// segment, leaving only unreserved characters (`A-Z`, `a-z`, `0-9`, `-`, `.`,
/// `_`, `~`) unencoded.
fn percent_encode_path_segment(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if is_unreserved {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0F) as usize] as char);
        }
    }
    out
}
