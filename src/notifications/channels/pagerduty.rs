//! Native PagerDuty Events API v2 notification channel.
//!
//! Posts structured Trigger and Resolve events to PagerDuty's Events API v2
//! (`https://events.pagerduty.com/v2/enqueue` in US or
//! `https://events.eu.pagerduty.com/v2/enqueue` in EU, or a custom `api_url`
//! override for relays/tests).
//!
//! Correlates Trigger, reminders, and Resolve via `Notification::dedup_key`
//! (populated by `proxy_alerts` from its stable per-policy `incident_key`).

use std::fmt;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use url::Url;

use crate::plugins::utils::http_client::PluginHttpClient;

use super::super::notification::{EventAction, Notification};
use super::super::outcome::{DeliveryAttempt, FailureClass};
use super::{
    EnvVarLookup, dispatch_json_request_classified, normalize_correlation_key,
    redacted_endpoint_url, resolve_exclusive_string_with_lookup, take_optional_nonempty_string,
    truncate_chars, truncate_json_string_to_bytes, validate_native_api_url,
};

pub const PAGERDUTY_US_EVENTS_URL: &str = "https://events.pagerduty.com/v2/enqueue";
pub const PAGERDUTY_EU_EVENTS_URL: &str = "https://events.eu.pagerduty.com/v2/enqueue";

/// PagerDuty Events API v2 hard ceiling for `payload.summary`.
const PAGERDUTY_SUMMARY_MAX_CHARS: usize = 1024;
/// PagerDuty Events API v2 hard ceiling for `dedup_key`.
const PAGERDUTY_DEDUP_KEY_MAX_CHARS: usize = 255;
/// PagerDuty Events API v2 integration/routing key length for native endpoints.
const PAGERDUTY_NATIVE_ROUTING_KEY_LEN: usize = 32;
/// Maximum routing key length accepted even for custom relay endpoints so a
/// configured key can never blow past PagerDuty's payload ceiling.
const PAGERDUTY_MAX_ROUTING_KEY_LEN: usize = 256;
/// Conservative ceiling on optional metadata strings (`source`, `component`,
/// `group`, `class`) so a single field cannot starve `custom_details`.
const PAGERDUTY_METADATA_MAX_CHARS: usize = 512;
/// Conservative cap on the serialized Events API v2 JSON body (PagerDuty's hard
/// limit is 512 KiB = 524,288 bytes).
const PAGERDUTY_MAX_PAYLOAD_BYTES: usize = 500 * 1024;
/// Cap on `custom_details.body` serialized JSON bytes so a massive body cannot
/// displace all structured fields.
const PAGERDUTY_CUSTOM_BODY_MAX_JSON_BYTES: usize = 64 * 1024;
/// Cap on each individual `custom_details.fields` entry value in serialized JSON bytes.
const PAGERDUTY_CUSTOM_FIELD_MAX_JSON_BYTES: usize = 4 * 1024;

pub const PAGERDUTY_CHANNEL_KEYS: &[&str] = &[
    "type",
    "routing_key",
    "routing_key_env",
    "region",
    "api_url",
    "api_url_env",
    "source",
    "component",
    "group",
    "class",
];

#[derive(Clone)]
pub struct PagerDutyChannel {
    name: Arc<str>,
    routing_key: Arc<str>,
    endpoint_url: Arc<str>,
    source: Option<Arc<str>>,
    component: Option<Arc<str>>,
    group: Option<Arc<str>>,
    class: Option<Arc<str>>,
}

impl fmt::Debug for PagerDutyChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PagerDutyChannel")
            .field("name", &self.name)
            .field("routing_key", &"[REDACTED]")
            .field("endpoint_url", &redacted_endpoint_url(&self.endpoint_url))
            .field("source", &self.source)
            .field("component", &self.component)
            .field("group", &self.group)
            .field("class", &self.class)
            .finish()
    }
}

#[allow(dead_code)] // Accessors and direct dispatch are part of the reusable channel surface.
impl PagerDutyChannel {
    pub fn new(name: &str, value: &Value) -> Result<Self, String> {
        Self::new_with_env_lookup(name, value, &|env_name| std::env::var(env_name))
    }

    pub fn new_with_env_lookup(
        name: &str,
        value: &Value,
        env_lookup: EnvVarLookup<'_>,
    ) -> Result<Self, String> {
        let routing_key = resolve_exclusive_string_with_lookup(
            value,
            "routing_key",
            "routing_key_env",
            name,
            env_lookup,
        )?
        .ok_or_else(|| {
            format!("channel {name:?} (pagerduty): `routing_key` or `routing_key_env` is required")
        })?;

        let region_url = match value.get("region") {
            Some(v) => match v.as_str() {
                Some("us") => PAGERDUTY_US_EVENTS_URL,
                Some("eu") => PAGERDUTY_EU_EVENTS_URL,
                Some(other) => {
                    return Err(format!(
                        "channel {name:?} (pagerduty): invalid `region` {other:?} (expected \"us\" or \"eu\")"
                    ));
                }
                None => {
                    return Err(format!(
                        "channel {name:?} (pagerduty): `region` must be a string"
                    ));
                }
            },
            None => PAGERDUTY_US_EVENTS_URL,
        };

        let endpoint_url = match resolve_exclusive_string_with_lookup(
            value,
            "api_url",
            "api_url_env",
            name,
            env_lookup,
        )? {
            Some(custom) => {
                validate_native_api_url(&custom, name, "pagerduty", "api_url")?;
                custom
            }
            None => region_url.to_string(),
        };

        if routing_key.len() > PAGERDUTY_MAX_ROUTING_KEY_LEN {
            return Err(format!(
                "channel {name:?} (pagerduty): `routing_key` must be at most {PAGERDUTY_MAX_ROUTING_KEY_LEN} characters"
            ));
        }
        if !routing_key.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
            return Err(format!(
                "channel {name:?} (pagerduty): `routing_key` must contain only printable ASCII characters without whitespace or control characters"
            ));
        }
        if is_native_pagerduty_endpoint(&endpoint_url)
            && (routing_key.len() != PAGERDUTY_NATIVE_ROUTING_KEY_LEN
                || !routing_key.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(format!(
                "channel {name:?} (pagerduty): `routing_key` must be a 32-character hexadecimal PagerDuty Events API v2 integration key for native PagerDuty endpoints"
            ));
        }

        let source = take_optional_nonempty_string(value, "source", name, "pagerduty")?;
        let component = take_optional_nonempty_string(value, "component", name, "pagerduty")?;
        let group = take_optional_nonempty_string(value, "group", name, "pagerduty")?;
        let class = take_optional_nonempty_string(value, "class", name, "pagerduty")?;

        Ok(Self {
            name: Arc::from(name),
            routing_key: Arc::from(routing_key),
            endpoint_url: Arc::from(endpoint_url),
            source: source.map(Arc::from),
            component: component.map(Arc::from),
            group: group.map(Arc::from),
            class: class.map(Arc::from),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn endpoint_url(&self) -> &str {
        &self.endpoint_url
    }

    /// Build a PagerDuty Events API v2 JSON payload for `n`.
    ///
    /// Returns an error if `n.event_action == EventAction::Resolve` and `n.dedup_key`
    /// is missing or empty, because PagerDuty Events API v2 requires `dedup_key` to
    /// identify which incident to resolve.
    pub fn build_payload(&self, n: &Notification) -> Result<Value, String> {
        let dedup_key = n
            .dedup_key
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|k| normalize_correlation_key(k, PAGERDUTY_DEDUP_KEY_MAX_CHARS, "pd1"));

        if n.event_action == EventAction::Resolve {
            let Some(dedup_key) = dedup_key else {
                return Err(format!(
                    "pagerduty channel {:?}: resolve notification requires a non-empty `dedup_key`",
                    self.name
                ));
            };
            let resolve_payload = json!({
                "routing_key": self.routing_key.as_ref(),
                "event_action": "resolve",
                "dedup_key": dedup_key,
            });
            return self.enforce_payload_budget(resolve_payload);
        }

        let summary_raw = if !n.title.is_empty() {
            n.title.as_str()
        } else if !n.body.is_empty() {
            n.body.as_str()
        } else {
            "Ferrum Edge notification"
        };
        let summary = truncate_chars(summary_raw, PAGERDUTY_SUMMARY_MAX_CHARS);

        let source_raw = self
            .source
            .as_deref()
            .or_else(|| n.subject_id.as_deref().filter(|s| !s.is_empty()))
            .or_else(|| n.source.as_deref().filter(|s| !s.is_empty()))
            .unwrap_or("ferrum-edge");
        let source = truncate_chars(source_raw, PAGERDUTY_METADATA_MAX_CHARS);

        let mut pd_payload = Map::new();
        pd_payload.insert("summary".to_string(), json!(summary));
        pd_payload.insert("source".to_string(), json!(source));
        pd_payload.insert(
            "severity".to_string(),
            json!(n.severity.pagerduty_severity()),
        );
        pd_payload.insert("timestamp".to_string(), json!(n.fired_at.to_rfc3339()));
        if let Some(component) = self.component.as_deref() {
            pd_payload.insert(
                "component".to_string(),
                json!(truncate_chars(component, PAGERDUTY_METADATA_MAX_CHARS)),
            );
        }
        if let Some(group) = self.group.as_deref() {
            pd_payload.insert(
                "group".to_string(),
                json!(truncate_chars(group, PAGERDUTY_METADATA_MAX_CHARS)),
            );
        }
        if let Some(class) = self.class.as_deref() {
            pd_payload.insert(
                "class".to_string(),
                json!(truncate_chars(class, PAGERDUTY_METADATA_MAX_CHARS)),
            );
        }

        let mut envelope = Map::new();
        envelope.insert("routing_key".to_string(), json!(self.routing_key.as_ref()));
        envelope.insert("event_action".to_string(), json!("trigger"));
        if let Some(dedup_key) = dedup_key {
            envelope.insert("dedup_key".to_string(), json!(dedup_key));
        }
        envelope.insert("payload".to_string(), Value::Object(pd_payload));

        // Compute remaining serialized byte budget after the required envelope
        // fields so the complete JSON body never exceeds PagerDuty's 512 KiB limit.
        let base_bytes =
            serde_json::to_vec(&Value::Object(envelope.clone())).map_or(0, |bytes| bytes.len());
        let details_budget = PAGERDUTY_MAX_PAYLOAD_BYTES.saturating_sub(base_bytes + 64);
        let custom_details = build_bounded_custom_details(n, details_budget);
        if !custom_details.is_empty()
            && let Some(Value::Object(payload_obj)) = envelope.get_mut("payload")
        {
            payload_obj.insert("custom_details".to_string(), Value::Object(custom_details));
        }

        // Final backstop: drop optional `custom_details` if needed, then verify
        // that even the required envelope fits within PagerDuty's ceiling.
        let mut final_payload = Value::Object(envelope);
        if serde_json::to_vec(&final_payload)
            .is_ok_and(|bytes| bytes.len() > PAGERDUTY_MAX_PAYLOAD_BYTES)
            && let Some(Value::Object(payload_obj)) = final_payload.get_mut("payload")
        {
            payload_obj.remove("custom_details");
        }

        self.enforce_payload_budget(final_payload)
    }

    fn enforce_payload_budget(&self, payload: Value) -> Result<Value, String> {
        let serialized_len = serde_json::to_vec(&payload)
            .map_err(|_| {
                format!(
                    "pagerduty channel {:?}: failed to serialize Events API v2 payload",
                    self.name
                )
            })?
            .len();
        if serialized_len > PAGERDUTY_MAX_PAYLOAD_BYTES {
            return Err(format!(
                "pagerduty channel {:?}: serialized Events API v2 payload ({serialized_len} bytes) exceeds {PAGERDUTY_MAX_PAYLOAD_BYTES}-byte limit",
                self.name
            ));
        }
        Ok(payload)
    }

    pub async fn dispatch_classified(
        &self,
        notification: &Notification,
        http: &PluginHttpClient,
    ) -> DeliveryAttempt {
        let payload = match self.build_payload(notification) {
            Ok(payload) => payload,
            Err(message) => return DeliveryAttempt::failed(FailureClass::Permanent, message),
        };
        dispatch_json_request_classified(
            &self.endpoint_url,
            "pagerduty",
            "notification_pagerduty",
            &payload,
            &[],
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

/// Return true when `raw_url` targets one of PagerDuty's official US/EU Events
/// API v2 hosts (normalized via `Url::parse`, stripping any trailing DNS root
/// dot).
fn is_native_pagerduty_endpoint(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host = host.trim_end_matches('.');
    host.eq_ignore_ascii_case("events.pagerduty.com")
        || host.eq_ignore_ascii_case("events.eu.pagerduty.com")
}

/// Build PagerDuty `payload.custom_details` within `max_bytes` of serialized JSON.
fn build_bounded_custom_details(n: &Notification, max_bytes: usize) -> Map<String, Value> {
    let mut details = Map::new();
    if max_bytes < 16 {
        return details;
    }
    let mut used_bytes: usize = 2; // `{}`

    let mut try_insert_str = |key: &str, raw_val: &str, per_value_cap: usize| {
        let key_json_len = serde_json::to_string(key).map_or(key.len() + 2, |s| s.len());
        let overhead = key_json_len + 2; // `,"key":`
        if used_bytes + overhead + 2 > max_bytes {
            return;
        }
        let val_budget = (max_bytes - used_bytes - overhead).min(per_value_cap);
        let val = truncate_json_string_to_bytes(raw_val, val_budget);
        let val_json_len = serde_json::to_string(&val).map_or(val.len() + 2, |s| s.len());
        if used_bytes + overhead + val_json_len > max_bytes {
            return;
        }
        used_bytes += overhead + val_json_len;
        details.insert(key.to_string(), Value::String(val));
    };

    try_insert_str("ferrum_severity", n.severity.as_str(), 64);
    try_insert_str("event_action", n.event_action.as_str(), 64);
    if let Some(ns) = n.namespace.as_deref().filter(|s| !s.is_empty()) {
        try_insert_str("namespace", ns, 1024);
    }
    if let Some(src) = n.source.as_deref().filter(|s| !s.is_empty()) {
        try_insert_str("source", src, 1024);
    }
    if let Some(subj) = n.subject_id.as_deref().filter(|s| !s.is_empty()) {
        try_insert_str("subject_id", subj, 1024);
    }
    if !n.body.is_empty() {
        try_insert_str("body", &n.body, PAGERDUTY_CUSTOM_BODY_MAX_JSON_BYTES);
    }

    if !n.fields.is_empty() {
        let fields_overhead = r#","fields":{}"#.len();
        if used_bytes + fields_overhead < max_bytes {
            let mut fields_budget = max_bytes - used_bytes - fields_overhead;
            let mut fields_map = Map::new();
            for field in &n.fields {
                if field.name.is_empty() {
                    continue;
                }
                let key = truncate_json_string_to_bytes(&field.name, 256);
                if fields_map.contains_key(&key) {
                    continue;
                }
                let key_json_len = serde_json::to_string(&key).map_or(key.len() + 2, |s| s.len());
                let entry_overhead = key_json_len + 2; // `,"k":`
                if entry_overhead + 2 > fields_budget {
                    break;
                }
                let val_budget =
                    (fields_budget - entry_overhead).min(PAGERDUTY_CUSTOM_FIELD_MAX_JSON_BYTES);
                let val = truncate_json_string_to_bytes(&field.value, val_budget);
                let val_json_len = serde_json::to_string(&val).map_or(val.len() + 2, |s| s.len());
                if entry_overhead + val_json_len > fields_budget {
                    break;
                }
                fields_budget -= entry_overhead + val_json_len;
                fields_map.insert(key, Value::String(val));
            }
            if !fields_map.is_empty() {
                details.insert("fields".to_string(), Value::Object(fields_map));
            }
        }
    }

    details
}
