//! Notification channel implementations.
//!
//! Each channel takes a generic [`Notification`] and projects it into its own
//! payload shape (or, for the email channel, an RFC 5322 message). The
//! [`NotificationChannel`] enum provides a uniform
//! `dispatch` surface so callers can hand a list of `Arc<NotificationChannel>`
//! to [`crate::notifications::dispatch::dispatch_one`] without caring which
//! transport each one uses.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use http::header::{HeaderName, HeaderValue};
use serde_json::Value;
use url::Url;

use crate::config::BackendEgressPolicy;
use crate::plugins::utils::http_client::{PluginHttpClient, PluginHttpFailure};
use crate::plugins::utils::plugin_secret_env::validate_plugin_secret_env_name;
use crate::plugins::utils::response_body::{BoundedReadError, measure_response_body_bounded};
use crate::retry::ErrorClass;
use crate::util::unknown_keys::{near_miss_for_missing_key, reject_unknown_keys};

use super::notification::Notification;
use super::outcome::{DeliveryAttempt, FailureClass, http_status_failure};

pub mod discord;
pub mod email;
pub mod opsgenie;
pub mod pagerduty;
pub mod slack;
pub mod teams;
pub mod webhook;

/// Webhook acknowledgements are normally a few hundred bytes. The 1 MiB cap is
/// only a DoS guard so a misbehaving sink cannot make us stream an unbounded
/// body just to keep the keep-alive connection reusable. The drain path counts
/// and discards chunks instead of buffering them, so memory tracks the current
/// response chunk and transport buffers rather than this full cap. Intentionally
/// hardcoded rather than exposed as an env knob: it bounds adversarial behavior,
/// not legitimate payload sizes (webhook ACKs are <1 KiB across Slack, Teams,
/// Discord, and PagerDuty), so making it tunable would invite bikeshedding on a
/// value that has no operator-meaningful target.
const RESPONSE_BODY_DRAIN_LIMIT_BYTES_U64: u64 = 1024 * 1024;
const RESPONSE_BODY_DRAIN_LIMIT_BYTES: usize = RESPONSE_BODY_DRAIN_LIMIT_BYTES_U64 as usize;

const SLACK_CHANNEL_KEYS: &[&str] = &[
    "type",
    "webhook_url",
    "webhook_url_env",
    "channel_override",
    "username",
    "icon_emoji",
];
const TEAMS_CHANNEL_KEYS: &[&str] = &["type", "webhook_url", "webhook_url_env"];
const DISCORD_CHANNEL_KEYS: &[&str] = &["type", "webhook_url", "webhook_url_env", "username"];
const WEBHOOK_CHANNEL_KEYS: &[&str] = &[
    "type",
    "url",
    "url_env",
    "method",
    "headers",
    "body_template",
];

#[allow(unused_imports)]
pub use discord::DiscordChannel;
#[allow(unused_imports)]
pub use email::{EMAIL_CHANNEL_KEYS, EMAIL_TEMPLATE_VARS, EmailChannel, TlsMode};
#[allow(unused_imports)]
pub use opsgenie::{
    OPSGENIE_CHANNEL_KEYS, OPSGENIE_EU_API_URL, OPSGENIE_US_API_URL, OpsgenieChannel,
};
#[allow(unused_imports)]
pub use pagerduty::{
    PAGERDUTY_CHANNEL_KEYS, PAGERDUTY_EU_EVENTS_URL, PAGERDUTY_US_EVENTS_URL, PagerDutyChannel,
};
#[allow(unused_imports)]
pub use slack::SlackChannel;
#[allow(unused_imports)]
pub use teams::TeamsChannel;
#[allow(unused_imports)]
pub use webhook::{HttpMethod, NOTIFICATION_TEMPLATE_VARS, WebhookChannel};

#[derive(Debug, Clone)]
pub enum NotificationChannel {
    Slack(SlackChannel),
    Teams(TeamsChannel),
    Discord(DiscordChannel),
    Webhook(WebhookChannel),
    /// Boxed: the SMTP channel carries substantially more state (TLS identity,
    /// credentials, templates, timeouts, session semaphore) than the
    /// webhook-shaped variants, and every channel is already handled behind an
    /// `Arc`, so the indirection costs nothing on the dispatch path.
    Email(Box<EmailChannel>),
    PagerDuty(PagerDutyChannel),
    Opsgenie(OpsgenieChannel),
}

#[allow(dead_code)] // Public dispatch surface for non-plugin callers + tests.
impl NotificationChannel {
    pub fn name(&self) -> &str {
        match self {
            Self::Slack(c) => c.name(),
            Self::Teams(c) => c.name(),
            Self::Discord(c) => c.name(),
            Self::Webhook(c) => c.name(),
            Self::Email(c) => c.name(),
            Self::PagerDuty(c) => c.name(),
            Self::Opsgenie(c) => c.name(),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Slack(_) => "slack",
            Self::Teams(_) => "teams",
            Self::Discord(_) => "discord",
            Self::Webhook(_) => "webhook",
            Self::Email(_) => "email",
            Self::PagerDuty(_) => "pagerduty",
            Self::Opsgenie(_) => "opsgenie",
        }
    }

    pub fn warmup_hostnames(&self) -> Vec<String> {
        match self {
            Self::Slack(c) => hostname_from_url(c.webhook_url()),
            Self::Teams(c) => hostname_from_url(c.webhook_url()),
            Self::Discord(c) => hostname_from_url(c.webhook_url()),
            Self::Webhook(c) => hostname_from_url(c.url()),
            // The SMTP endpoint is a bare host, not a credential-bearing URL,
            // so warmup exposes the hostname without any redaction concern.
            Self::Email(c) => c.warmup_hostnames(),
            Self::PagerDuty(c) => hostname_from_url(c.endpoint_url()),
            Self::Opsgenie(c) => hostname_from_url(c.base_url()),
        }
    }

    /// Dispatch with no extra template variables. Convenience for callers
    /// that don't need to inject domain-specific context (today: anything
    /// except the proxy_alerts plugin).
    pub async fn dispatch(
        &self,
        notification: &Notification,
        http: &PluginHttpClient,
    ) -> Result<(), String> {
        let extras: HashMap<String, String> = HashMap::new();
        self.dispatch_with_vars(notification, &extras, http).await
    }

    /// Dispatch with an extra template-variable map. Variables are consumed by
    /// the operator-templated channels ([`WebhookChannel`], [`EmailChannel`]);
    /// the fixed-payload channels (Slack/Teams/Discord) ignore them.
    pub async fn dispatch_with_vars(
        &self,
        notification: &Notification,
        extras: &HashMap<String, String>,
        http: &PluginHttpClient,
    ) -> Result<(), String> {
        match self.dispatch_classified(notification, extras, http).await {
            DeliveryAttempt::Success => Ok(()),
            DeliveryAttempt::Failed { message, .. } => Err(message),
        }
    }

    /// Classified dispatch used by the retrying delivery runner.
    pub async fn dispatch_classified(
        &self,
        notification: &Notification,
        extras: &HashMap<String, String>,
        http: &PluginHttpClient,
    ) -> DeliveryAttempt {
        match self {
            Self::Slack(c) => {
                let payload = c.build_payload(notification);
                dispatch_json_payload_classified(
                    c.webhook_url(),
                    "slack",
                    "notification_slack",
                    &payload,
                    http,
                )
                .await
            }
            Self::Teams(c) => {
                let payload = c.build_payload(notification);
                dispatch_json_payload_classified(
                    c.webhook_url(),
                    "teams",
                    "notification_teams",
                    &payload,
                    http,
                )
                .await
            }
            Self::Discord(c) => {
                let payload = c.build_payload(notification);
                dispatch_json_payload_classified(
                    c.webhook_url(),
                    "discord",
                    "notification_discord",
                    &payload,
                    http,
                )
                .await
            }
            Self::Webhook(c) => {
                c.dispatch_with_vars_classified(notification, extras, http)
                    .await
            }
            Self::Email(c) => c.dispatch_classified(notification, extras, http).await,
            Self::PagerDuty(c) => c.dispatch_classified(notification, http).await,
            Self::Opsgenie(c) => c.dispatch_classified(notification, http).await,
        }
    }
}

/// Parse a `{ name -> ChannelDef }` JSON object into typed channels.
/// Supply the resolved egress policy carried by the delivery client so SMTP
/// literal admission and per-send screening enforce the same configuration.
///
/// Returns an error on:
/// - Empty map.
/// - Channel name not matching `[A-Za-z0-9_-]+`.
/// - Missing or unknown `"type"` discriminant.
/// - Per-channel validation failure (URL parse, missing required fields).
pub fn parse_channels(
    backend_allow_ips: &BackendEgressPolicy,
    value: &Value,
) -> Result<HashMap<String, Arc<NotificationChannel>>, String> {
    let map = value
        .as_object()
        .ok_or_else(|| "`channels` must be an object".to_string())?;
    if map.is_empty() {
        return Err("`channels` must contain at least one channel".to_string());
    }
    let mut out = HashMap::with_capacity(map.len());
    for (name, def) in map {
        validate_channel_name(name)?;
        let channel = build_channel(name, def, backend_allow_ips)?;
        out.insert(name.clone(), Arc::new(channel));
    }
    Ok(out)
}

fn validate_channel_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("channel name must not be empty".to_string());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "channel name {name:?} must match [A-Za-z0-9_-]+ (got disallowed characters)"
        ));
    }
    Ok(())
}

fn build_channel(
    name: &str,
    def: &Value,
    backend_allow_ips: &BackendEgressPolicy,
) -> Result<NotificationChannel, String> {
    let obj = def
        .as_object()
        .ok_or_else(|| format!("channel {name:?}: definition must be an object"))?;
    let kind = match obj.get("type") {
        Some(v) => v
            .as_str()
            .ok_or_else(|| format!("channel {name:?}: `type` must be a string"))?,
        None => {
            return Err(match near_miss_for_missing_key(obj, "type") {
                Some(typo) => format!(
                    "channel {name:?}: `type` is required (did you mean `type` instead of {typo:?}?)"
                ),
                None => format!("channel {name:?}: `type` is required"),
            });
        }
    };
    let path = format!("channels.{name}");
    match kind {
        "slack" => {
            reject_unknown_keys(obj, &path, SLACK_CHANNEL_KEYS, "`channels`: ")?;
            Ok(NotificationChannel::Slack(SlackChannel::new(name, def)?))
        }
        "teams" => {
            reject_unknown_keys(obj, &path, TEAMS_CHANNEL_KEYS, "`channels`: ")?;
            Ok(NotificationChannel::Teams(TeamsChannel::new(name, def)?))
        }
        "discord" => {
            reject_unknown_keys(obj, &path, DISCORD_CHANNEL_KEYS, "`channels`: ")?;
            Ok(NotificationChannel::Discord(DiscordChannel::new(
                name, def,
            )?))
        }
        "webhook" => {
            reject_unknown_keys(obj, &path, WEBHOOK_CHANNEL_KEYS, "`channels`: ")?;
            Ok(NotificationChannel::Webhook(WebhookChannel::new(
                name, def,
            )?))
        }
        "email" => {
            reject_unknown_keys(obj, &path, EMAIL_CHANNEL_KEYS, "`channels`: ")?;
            Ok(NotificationChannel::Email(Box::new(EmailChannel::new(
                name,
                def,
                backend_allow_ips,
            )?)))
        }
        "pagerduty" => {
            reject_unknown_keys(obj, &path, PAGERDUTY_CHANNEL_KEYS, "`channels`: ")?;
            Ok(NotificationChannel::PagerDuty(PagerDutyChannel::new(
                name, def,
            )?))
        }
        "opsgenie" => {
            reject_unknown_keys(obj, &path, OPSGENIE_CHANNEL_KEYS, "`channels`: ")?;
            Ok(NotificationChannel::Opsgenie(OpsgenieChannel::new(
                name, def,
            )?))
        }
        other => Err(format!(
            "channel {name:?}: unknown `type` {other:?} (expected one of: slack, teams, discord, webhook, email, pagerduty, opsgenie)"
        )),
    }
}

/// Injected lookup for `*_env` channel fields. Production passes `std::env::var`.
pub(super) type EnvVarLookup<'a> = &'a dyn Fn(&str) -> Result<String, std::env::VarError>;

/// Helper used by every channel that accepts either an inline value or a
/// `*_env`-suffixed env-var reference. Returns the resolved string when one
/// of the two is set; returns `Ok(None)` when neither is present.
///
/// The `*_env` reference must name a `FERRUM_PLUGIN_SECRET_<NAME>` variable
/// (see [`crate::plugins::utils::plugin_secret_env`]): channel configs are
/// written through plugin config, so any other process variable is refused
/// before it is read.
///
/// Env-var resolution feeds through the gateway's existing secret resolver
/// (`src/secrets/`) — any `_FILE`/`_VAULT`/`_AWS`/`_AZURE`/`_GCP` suffix
/// applied at startup will already have populated the named env var by the
/// time channels are constructed.
pub(super) fn resolve_optional_string(
    value: &Value,
    key: &str,
    env_key: &str,
    channel: &str,
) -> Result<Option<String>, String> {
    resolve_optional_string_with_lookup(value, key, env_key, channel, &|name| std::env::var(name))
}

pub(super) fn resolve_optional_string_with_lookup(
    value: &Value,
    key: &str,
    env_key: &str,
    channel: &str,
    env_lookup: EnvVarLookup<'_>,
) -> Result<Option<String>, String> {
    if let Some(v) = value.get(key) {
        let s = v
            .as_str()
            .ok_or_else(|| format!("channel {channel:?}: `{key}` must be a string"))?;
        if s.is_empty() {
            return Err(format!("channel {channel:?}: `{key}` must not be empty"));
        }
        return Ok(Some(s.to_string()));
    }
    if let Some(v) = value.get(env_key) {
        let env_name = v
            .as_str()
            .ok_or_else(|| format!("channel {channel:?}: `{env_key}` must be a string"))?;
        if env_name.is_empty() {
            return Err(format!(
                "channel {channel:?}: `{env_key}` must not be empty"
            ));
        }
        validate_plugin_secret_env_name(&format!("channel {channel:?}: `{env_key}`"), env_name)?;
        let resolved = env_lookup(env_name).map_err(|_| {
            format!(
                "channel {channel:?}: env var {env_name:?} (referenced by `{env_key}`) is not set"
            )
        })?;
        if resolved.is_empty() {
            return Err(format!(
                "channel {channel:?}: env var {env_name:?} (referenced by `{env_key}`) resolved to empty string"
            ));
        }
        return Ok(Some(resolved));
    }
    Ok(None)
}

pub(super) fn resolve_exclusive_string_with_lookup(
    value: &Value,
    key: &str,
    env_key: &str,
    channel: &str,
    env_lookup: EnvVarLookup<'_>,
) -> Result<Option<String>, String> {
    if value.get(key).is_some() && value.get(env_key).is_some() {
        return Err(format!(
            "channel {channel:?}: `{key}` and `{env_key}` are mutually exclusive"
        ));
    }
    resolve_optional_string_with_lookup(value, key, env_key, channel, env_lookup)
}

pub(super) fn take_optional_nonempty_string(
    value: &Value,
    key: &str,
    channel: &str,
    kind: &str,
) -> Result<Option<String>, String> {
    match value.get(key) {
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| format!("channel {channel:?} ({kind}): `{key}` must be a string"))?;
            if s.is_empty() {
                return Err(format!(
                    "channel {channel:?} ({kind}): `{key}` must not be empty"
                ));
            }
            Ok(Some(s.to_string()))
        }
        None => Ok(None),
    }
}

/// Truncate `input` to at most `max_chars` Unicode scalar values, appending
/// `"..."` when truncated and `max_chars > 3`.
pub(super) fn truncate_chars(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    if max_chars <= 3 {
        return input.chars().take(max_chars).collect();
    }
    let mut out: String = input.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

/// Preserve `raw` when it fits within `max_chars`; otherwise deterministically
/// hash it (`<prefix>-<sha256-hex>`) so Trigger and Resolve always produce the
/// exact same bounded correlation key without truncation collisions.
pub(super) fn normalize_correlation_key(raw: &str, max_chars: usize, prefix: &str) -> String {
    if raw.chars().count() <= max_chars {
        return raw.to_string();
    }
    hash_correlation_key(raw, prefix)
}

/// Deterministically hash `raw` into a fixed-length ASCII correlation key
/// (`<prefix>-<64 lowercase hex chars>`).
pub(super) fn hash_correlation_key(raw: &str, prefix: &str) -> String {
    use crate::fips::approved::Sha256;
    let mut hasher = Sha256::new();
    hasher.update(b"ferrum-edge/notifications/correlation-key/v1");
    hasher.update(prefix.as_bytes());
    hasher.update((raw.len() as u64).to_le_bytes());
    hasher.update(raw.as_bytes());
    format!("{prefix}-{}", hex::encode(hasher.finalize()))
}

/// Return the exact serialized UTF-8 byte length of `ch` inside a JSON string
/// literal (excluding the surrounding quotes).
#[inline]
pub(super) fn json_escaped_char_len(ch: char) -> usize {
    match ch {
        '"' | '\\' | '\u{0008}' | '\u{000C}' | '\n' | '\r' | '\t' => 2,
        c if (c as u32) < 0x20 => 6, // `\u00XX`
        c => c.len_utf8(),
    }
}

/// Truncate `input` so its JSON-serialized string representation (including the
/// two surrounding `"` quotes) fits within `max_json_bytes`, preserving valid
/// UTF-8 boundaries and appending `"..."` when truncated and room permits.
pub(super) fn truncate_json_string_to_bytes(input: &str, max_json_bytes: usize) -> String {
    if max_json_bytes < 2 {
        return String::new();
    }
    let content_budget = max_json_bytes - 2;
    let total_escaped: usize = input.chars().map(json_escaped_char_len).sum();
    if total_escaped <= content_budget {
        return input.to_string();
    }
    let ellipsis = if content_budget >= 3 { "..." } else { "" };
    let target = content_budget - ellipsis.len();
    let mut used = 0usize;
    let mut out = String::new();
    for ch in input.chars() {
        let len = json_escaped_char_len(ch);
        if used + len > target {
            break;
        }
        used += len;
        out.push(ch);
    }
    out.push_str(ellipsis);
    out
}

pub(super) fn validate_webhook_url(url: &str, channel: &str, kind: &str) -> Result<(), String> {
    validate_notification_url(url, channel, kind, "webhook_url")
}

pub(super) fn validate_notification_url(
    url: &str,
    channel: &str,
    kind: &str,
    field: &str,
) -> Result<(), String> {
    let parsed = Url::parse(url)
        .map_err(|_| format!("channel {channel:?} ({kind}): invalid `{field}`: invalid URL"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        s => {
            return Err(format!(
                "channel {channel:?} ({kind}): `{field}` must use http:// or https:// (got {s:?})"
            ));
        }
    }
    if parsed.host_str().is_none() {
        return Err(format!(
            "channel {channel:?} ({kind}): `{field}` must include a hostname"
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "channel {channel:?} ({kind}): `{field}` must not include username or password credentials"
        ));
    }
    Ok(())
}

/// Strict lexical + parser HTTP(S) URL validation for native channel `api_url`
/// overrides (PagerDuty, Opsgenie), matching `ProxyAlertsHttpUrl` and
/// `ProxyAlertsBaseHttpUrl` in `openapi.yaml` without changing acceptance rules
/// for legacy Slack/Teams/Discord/Webhook channels.
pub(super) fn validate_native_api_url(
    url: &str,
    channel: &str,
    kind: &str,
    field: &str,
) -> Result<(), String> {
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!(
            "channel {channel:?} ({kind}): invalid `{field}`: URL must not contain whitespace or control characters"
        ));
    }
    let after_scheme = if url
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        &url[7..]
    } else if url
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        &url[8..]
    } else {
        if let Ok(parsed) = Url::parse(url)
            && !matches!(parsed.scheme(), "http" | "https")
        {
            return Err(format!(
                "channel {channel:?} ({kind}): `{field}` must use http:// or https:// (got {:?})",
                parsed.scheme()
            ));
        }
        return Err(format!(
            "channel {channel:?} ({kind}): `{field}` must use http:// or https://"
        ));
    };
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() || authority.contains('\\') || authority.contains('%') {
        return Err(format!(
            "channel {channel:?} ({kind}): `{field}` must include a valid hostname"
        ));
    }
    if authority.contains('@') {
        return Err(format!(
            "channel {channel:?} ({kind}): `{field}` must not include username or password credentials"
        ));
    }
    let port_part = if let Some(rest) = authority.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err(format!(
                "channel {channel:?} ({kind}): invalid `{field}`: malformed IPv6 host"
            ));
        };
        let after_bracket = &rest[close + 1..];
        if after_bracket.is_empty() {
            None
        } else if let Some(port) = after_bracket.strip_prefix(':') {
            Some(port)
        } else {
            return Err(format!(
                "channel {channel:?} ({kind}): invalid `{field}`: invalid authority"
            ));
        }
    } else if let Some((_, port)) = authority.rsplit_once(':') {
        Some(port)
    } else {
        None
    };
    if let Some(port) = port_part
        && (port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err())
    {
        return Err(format!(
            "channel {channel:?} ({kind}): invalid `{field}`: invalid port"
        ));
    }
    validate_notification_url(url, channel, kind, field)
}

/// Redact a webhook endpoint for logs/errors. Incoming webhook credentials
/// commonly live in the URL path or query string, so keep only scheme/host/port.
pub(super) fn redacted_endpoint_url(raw: &str) -> String {
    let Ok(mut url) = Url::parse(raw) else {
        return "redacted-url".to_string();
    };
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    url.set_path("/redacted");
    url.to_string()
}

pub(super) async fn dispatch_json_payload(
    webhook_url: &str,
    channel: &'static str,
    client_label: &'static str,
    payload: &Value,
    http: &PluginHttpClient,
) -> Result<(), String> {
    match dispatch_json_payload_classified(webhook_url, channel, client_label, payload, http).await
    {
        DeliveryAttempt::Success => Ok(()),
        DeliveryAttempt::Failed { message, .. } => Err(message),
    }
}

pub(super) async fn dispatch_json_payload_classified(
    webhook_url: &str,
    channel: &'static str,
    client_label: &'static str,
    payload: &Value,
    http: &PluginHttpClient,
) -> DeliveryAttempt {
    dispatch_json_request_classified(webhook_url, channel, client_label, payload, &[], http).await
}

pub(super) async fn dispatch_json_request_classified(
    url: &str,
    channel: &'static str,
    client_label: &'static str,
    payload: &Value,
    extra_headers: &[(HeaderName, HeaderValue)],
    http: &PluginHttpClient,
) -> DeliveryAttempt {
    let redacted_url = redacted_endpoint_url(url);
    let Ok(client) = http.get() else {
        return client_unavailable(channel, &redacted_url);
    };
    let mut req = client.post(url);
    for (name, value) in extra_headers {
        req = req.header(name.clone(), value.clone());
    }
    let req = req.json(payload);
    let latency = AtomicU64::new(0);
    let resp = match http
        .execute_redacted_tracked_classified_single_attempt(
            req,
            client_label,
            &redacted_url,
            &latency,
        )
        .await
    {
        Ok(resp) => resp,
        Err(failure) => return classified_transport_failure(channel, &failure, &redacted_url),
    };
    finalize_dispatch_response_classified(resp, channel, &redacted_url).await
}

pub(super) fn classified_transport_failure(
    channel: &str,
    failure: &PluginHttpFailure,
    redacted_url: &str,
) -> DeliveryAttempt {
    let class = if failure.error_class == ErrorClass::DispatchPolicyRejected {
        FailureClass::Permanent
    } else {
        FailureClass::Transient
    };
    DeliveryAttempt::failed(
        class,
        format!(
            "{channel} dispatch failed ({}) calling {redacted_url}",
            failure.error_class
        ),
    )
}

pub(super) fn client_unavailable(channel: &str, redacted_url: &str) -> DeliveryAttempt {
    DeliveryAttempt::failed(
        FailureClass::Permanent,
        format!(
            "{channel} dispatch failed (plugin HTTP client unavailable) calling {redacted_url}"
        ),
    )
}

async fn drain_response_body_redacted(
    resp: reqwest::Response,
    channel: &str,
    redacted_url: &str,
) -> Result<(), String> {
    // Best-effort early reject when the peer advertises an oversized
    // Content-Length: saves one chunk read and the connection-close cost
    // on HTTP/1.x. `content_length()` returns `None` for chunked / HTTP/2/3
    // responses without an explicit header, so the streaming check below
    // is the load-bearing backstop — not a duplicate.
    if let Some(content_length) = resp.content_length()
        && content_length > RESPONSE_BODY_DRAIN_LIMIT_BYTES_U64
    {
        // Keep this wording distinct from the streaming abort below; tests use
        // "before reading" vs. "after reading" to pin the intended path.
        return Err(format!(
            "{channel} dispatch response body exceeds drain limit {RESPONSE_BODY_DRAIN_LIMIT_BYTES} bytes before reading response advertising Content-Length {content_length} from {redacted_url}"
        ));
    }

    // Reached only from `finalize_dispatch_response_classified` after a 2xx
    // status check, so this is the size-bounded drain on a successful response:
    // it measures chunk lengths and discards the bytes, never buffering
    // anything we will not inspect.
    measure_response_body_bounded(resp, RESPONSE_BODY_DRAIN_LIMIT_BYTES)
        .await
        .map(|_| ())
        .map_err(|e| match e {
            BoundedReadError::LimitExceeded {
                read_so_far,
                max_bytes,
            } => format!(
                "{channel} dispatch response body exceeds drain limit {max_bytes} bytes after reading {read_so_far} bytes from {redacted_url}"
            ),
            BoundedReadError::Stream(e) => {
                format!(
                    "{channel} dispatch body read failed: {} reading response from {redacted_url}",
                    reqwest_error_class(&e)
                )
            }
        })
}

pub(super) async fn finalize_dispatch_response_classified(
    resp: reqwest::Response,
    channel: &str,
    redacted_url: &str,
) -> DeliveryAttempt {
    let status = resp.status();
    if !status.is_success() {
        // Keep non-success diagnostics status-only. Notification endpoint URLs
        // often contain credentials, and response bodies are untrusted and not
        // needed to identify a failed send.
        return http_status_failure(channel, status, redacted_url);
    }
    // A 2xx with an abusive response body is still a dispatch failure: success
    // status does not buy an endpoint permission to make us read forever.
    // Oversized / drain failures after a committed 2xx are permanent (the
    // peer accepted the notification; retrying would duplicate the alert).
    match drain_response_body_redacted(resp, channel, redacted_url).await {
        Ok(()) => DeliveryAttempt::Success,
        Err(message) => DeliveryAttempt::failed(FailureClass::Permanent, message),
    }
}

fn reqwest_error_class(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connect error"
    } else if error.is_body() {
        "body error"
    } else if error.is_decode() {
        "decode error"
    } else if error.is_status() {
        "status error"
    } else if error.is_redirect() {
        "redirect error"
    } else if error.is_request() {
        "request error"
    } else {
        "error"
    }
}

fn hostname_from_url(raw: &str) -> Vec<String> {
    Url::parse(raw)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .into_iter()
        .collect()
}
