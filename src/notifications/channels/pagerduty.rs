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

use crate::plugins::utils::http_client::PluginHttpClient;

use super::super::notification::{EventAction, Notification};
use super::super::outcome::{DeliveryAttempt, FailureClass};
use super::{
    EnvVarLookup, dispatch_json_request_classified, normalize_correlation_key,
    redacted_endpoint_url, resolve_exclusive_string_with_lookup, take_optional_nonempty_string,
    truncate_chars, validate_notification_url,
};

pub const PAGERDUTY_US_EVENTS_URL: &str = "https://events.pagerduty.com/v2/enqueue";
pub const PAGERDUTY_EU_EVENTS_URL: &str = "https://events.eu.pagerduty.com/v2/enqueue";

/// PagerDuty Events API v2 hard ceiling for `payload.summary`.
const PAGERDUTY_SUMMARY_MAX_CHARS: usize = 1024;
/// PagerDuty Events API v2 hard ceiling for `dedup_key`.
const PAGERDUTY_DEDUP_KEY_MAX_CHARS: usize = 255;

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
                if custom.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    return Err(format!(
                        "channel {name:?} (pagerduty): invalid `api_url`: URL must not contain whitespace or control characters"
                    ));
                }
                validate_notification_url(&custom, name, "pagerduty", "api_url")?;
                custom
            }
            None => region_url.to_string(),
        };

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
            return Ok(json!({
                "routing_key": self.routing_key.as_ref(),
                "event_action": "resolve",
                "dedup_key": dedup_key,
            }));
        }

        let summary_raw = if !n.title.is_empty() {
            n.title.as_str()
        } else if !n.body.is_empty() {
            n.body.as_str()
        } else {
            "Ferrum Edge notification"
        };
        let summary = truncate_chars(summary_raw, PAGERDUTY_SUMMARY_MAX_CHARS);

        let source = self
            .source
            .as_deref()
            .or_else(|| n.subject_id.as_deref().filter(|s| !s.is_empty()))
            .or_else(|| n.source.as_deref().filter(|s| !s.is_empty()))
            .unwrap_or("ferrum-edge");

        let mut custom_details = Map::new();
        if !n.body.is_empty() {
            custom_details.insert("body".to_string(), json!(n.body));
        }
        custom_details.insert("ferrum_severity".to_string(), json!(n.severity.as_str()));
        custom_details.insert("event_action".to_string(), json!(n.event_action.as_str()));
        if let Some(ns) = n.namespace.as_deref().filter(|s| !s.is_empty()) {
            custom_details.insert("namespace".to_string(), json!(ns));
        }
        if let Some(src) = n.source.as_deref().filter(|s| !s.is_empty()) {
            custom_details.insert("source".to_string(), json!(src));
        }
        if let Some(subj) = n.subject_id.as_deref().filter(|s| !s.is_empty()) {
            custom_details.insert("subject_id".to_string(), json!(subj));
        }
        if !n.fields.is_empty() {
            let mut fields_map = Map::with_capacity(n.fields.len());
            for field in &n.fields {
                fields_map.insert(field.name.clone(), json!(field.value));
            }
            custom_details.insert("fields".to_string(), Value::Object(fields_map));
        }

        let mut pd_payload = Map::new();
        pd_payload.insert("summary".to_string(), json!(summary));
        pd_payload.insert("source".to_string(), json!(source));
        pd_payload.insert(
            "severity".to_string(),
            json!(n.severity.pagerduty_severity()),
        );
        pd_payload.insert("timestamp".to_string(), json!(n.fired_at.to_rfc3339()));
        if let Some(component) = self.component.as_deref() {
            pd_payload.insert("component".to_string(), json!(component));
        }
        if let Some(group) = self.group.as_deref() {
            pd_payload.insert("group".to_string(), json!(group));
        }
        if let Some(class) = self.class.as_deref() {
            pd_payload.insert("class".to_string(), json!(class));
        }
        pd_payload.insert("custom_details".to_string(), Value::Object(custom_details));

        let mut envelope = Map::new();
        envelope.insert("routing_key".to_string(), json!(self.routing_key.as_ref()));
        envelope.insert("event_action".to_string(), json!("trigger"));
        if let Some(dedup_key) = dedup_key {
            envelope.insert("dedup_key".to_string(), json!(dedup_key));
        }
        envelope.insert("payload".to_string(), Value::Object(pd_payload));
        Ok(Value::Object(envelope))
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
