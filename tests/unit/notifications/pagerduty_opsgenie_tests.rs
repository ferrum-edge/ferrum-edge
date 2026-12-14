//! Unit tests for native PagerDuty Events API v2 and Opsgenie Alert API v2
//! notification channels.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use ferrum_edge::config::{BackendAllowIps, BackendEgressPolicy};
use ferrum_edge::notifications::channels::{
    OPSGENIE_EU_API_URL, OPSGENIE_US_API_URL, OpsgenieChannel, PAGERDUTY_EU_EVENTS_URL,
    PAGERDUTY_US_EVENTS_URL, PagerDutyChannel,
};
use ferrum_edge::notifications::{
    DeliveryAttempt, DeliveryMetrics, DeliveryRetryPolicy, DispatchGeneration, EventAction,
    FailureClass, Notification, NotificationField, Severity, dispatch_one,
};
use ferrum_edge::plugins::utils::http_client::PluginHttpClient;
use ferrum_edge::time_compat::UtcTimestamp;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use super::parse_channels;

fn sample_notification(event_action: EventAction) -> Notification {
    Notification::builder("[ALERT] proxy_5xx on api-gateway")
        .body("5/100 requests matched [503] over 60s")
        .severity(Severity::High)
        .event_action(event_action)
        .source("proxy_alerts:proxy_5xx")
        .subject_id("api-gateway")
        .namespace("ferrum")
        .dedup_key("pa1-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        .fired_at("2026-05-14T10:00:00Z".parse::<UtcTimestamp>().unwrap())
        .field("Rule", "proxy_5xx")
        .field("Observed", "5.00%")
        .build()
}

#[derive(Debug, Clone)]
struct CapturedRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Value,
}

async fn spawn_capture_server(
    responses: Vec<(u16, &'static str)>,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<CapturedRequest>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        for (status, body_text) in responses {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut header_end = None;
            let mut content_length = 0usize;
            loop {
                let n = socket.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let head = std::str::from_utf8(&raw[..pos]).unwrap();
                    for line in head.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && raw.len() >= end + content_length
                {
                    break;
                }
            }

            let end = header_end.expect("HTTP headers received");
            let head = std::str::from_utf8(&raw[..end - 4]).unwrap();
            let mut lines = head.lines();
            let req_line = lines.next().unwrap();
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap().to_string();
            let target = parts.next().unwrap().to_string();
            let mut headers = HashMap::new();
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }
            let body_slice = &raw[end..end + content_length];
            let body: Value = serde_json::from_slice(body_slice).unwrap();
            captured_bg.lock().unwrap().push(CapturedRequest {
                method,
                target,
                headers,
                body,
            });

            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_text.len(),
                body_text
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    (addr, captured, handle)
}

const VALID_PD_KEY: &str = "0123456789abcdef0123456789abcdef";

#[test]
fn pagerduty_parse_regions_overrides_env_lookup_and_debug_redaction() {
    let us = PagerDutyChannel::new(
        "pd_us",
        &json!({
            "type": "pagerduty",
            "routing_key": VALID_PD_KEY
        }),
    )
    .unwrap();
    assert_eq!(us.name(), "pd_us");
    assert_eq!(us.endpoint_url(), PAGERDUTY_US_EVENTS_URL);

    let eu = PagerDutyChannel::new(
        "pd_eu",
        &json!({
            "type": "pagerduty",
            "routing_key": VALID_PD_KEY,
            "region": "eu"
        }),
    )
    .unwrap();
    assert_eq!(eu.endpoint_url(), PAGERDUTY_EU_EVENTS_URL);

    // Native endpoint via env var requires 32-hex format
    let bad_env = |k: &str| match k {
        "FERRUM_PLUGIN_SECRET_PD_KEY" => Ok("too-short-for-native".to_string()),
        _ => Err(std::env::VarError::NotPresent),
    };
    assert!(
        PagerDutyChannel::new_with_env_lookup(
            "pd_bad_env",
            &json!({
                "type": "pagerduty",
                "routing_key_env": "FERRUM_PLUGIN_SECRET_PD_KEY"
            }),
            &bad_env,
        )
        .is_err()
    );

    // Native endpoint via api_url_env also requires 32-hex format
    let native_url_bad_key_env = |k: &str| match k {
        "FERRUM_PLUGIN_SECRET_PD_KEY" => Ok("short-key".to_string()),
        "FERRUM_PLUGIN_SECRET_PD_URL" => {
            Ok("https://events.eu.pagerduty.com/v2/enqueue".to_string())
        }
        _ => Err(std::env::VarError::NotPresent),
    };
    assert!(
        PagerDutyChannel::new_with_env_lookup(
            "pd_native_env_url",
            &json!({
                "type": "pagerduty",
                "routing_key_env": "FERRUM_PLUGIN_SECRET_PD_KEY",
                "api_url_env": "FERRUM_PLUGIN_SECRET_PD_URL"
            }),
            &native_url_bad_key_env,
        )
        .is_err()
    );

    let good_native_env = |k: &str| match k {
        "FERRUM_PLUGIN_SECRET_PD_KEY" => Ok(VALID_PD_KEY.to_string()),
        _ => Err(std::env::VarError::NotPresent),
    };
    assert!(
        PagerDutyChannel::new_with_env_lookup(
            "pd_good_env",
            &json!({
                "type": "pagerduty",
                "routing_key_env": "FERRUM_PLUGIN_SECRET_PD_KEY"
            }),
            &good_native_env,
        )
        .is_ok()
    );

    let env_lookup = |k: &str| match k {
        "FERRUM_PLUGIN_SECRET_PD_KEY" => Ok("env-secret-routing-key".to_string()),
        "FERRUM_PLUGIN_SECRET_PD_URL" => {
            Ok("https://relay.example.com/secret-path?token=leaked".to_string())
        }
        _ => Err(std::env::VarError::NotPresent),
    };
    let custom = PagerDutyChannel::new_with_env_lookup(
        "pd_custom",
        &json!({
            "type": "pagerduty",
            "routing_key_env": "FERRUM_PLUGIN_SECRET_PD_KEY",
            "api_url_env": "FERRUM_PLUGIN_SECRET_PD_URL",
            "source": "edge-prod",
            "component": "proxy",
            "group": "ingress",
            "class": "5xx"
        }),
        &env_lookup,
    )
    .unwrap();
    assert_eq!(
        custom.endpoint_url(),
        "https://relay.example.com/secret-path?token=leaked"
    );

    let debug = format!("{custom:?}");
    assert!(!debug.contains("env-secret-routing-key"), "{debug}");
    assert!(!debug.contains("secret-path"), "{debug}");
    assert!(!debug.contains("leaked"), "{debug}");
    assert!(debug.contains("[REDACTED]"), "{debug}");
}

#[test]
fn pagerduty_rejects_invalid_configs_and_disallowed_env_names() {
    for (desc, def) in [
        ("missing routing key", json!({"type": "pagerduty"})),
        (
            "short non-hex key on native endpoint",
            json!({
                "type": "pagerduty",
                "routing_key": "short-key"
            }),
        ),
        (
            "32-char non-hex key on native endpoint",
            json!({
                "type": "pagerduty",
                "routing_key": "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
            }),
        ),
        (
            "whitespace-only key on custom relay",
            json!({
                "type": "pagerduty",
                "routing_key": "   ",
                "api_url": "https://relay.example.com/v2/enqueue"
            }),
        ),
        (
            "both routing_key and routing_key_env",
            json!({
                "type": "pagerduty",
                "routing_key": VALID_PD_KEY,
                "routing_key_env": "FERRUM_PLUGIN_SECRET_PD_KEY"
            }),
        ),
        (
            "disallowed env var prefix",
            json!({
                "type": "pagerduty",
                "routing_key_env": "FERRUM_ADMIN_JWT_SECRET"
            }),
        ),
        (
            "invalid region",
            json!({
                "type": "pagerduty",
                "routing_key": VALID_PD_KEY,
                "region": "ap-southeast-1"
            }),
        ),
        (
            "both api_url and api_url_env",
            json!({
                "type": "pagerduty",
                "routing_key": VALID_PD_KEY,
                "api_url": "https://relay.example.com/v2/enqueue",
                "api_url_env": "FERRUM_PLUGIN_SECRET_PD_URL"
            }),
        ),
        (
            "ftp api_url",
            json!({
                "type": "pagerduty",
                "routing_key": VALID_PD_KEY,
                "api_url": "ftp://relay.example.com/v2/enqueue"
            }),
        ),
        (
            "userinfo api_url",
            json!({
                "type": "pagerduty",
                "routing_key": VALID_PD_KEY,
                "api_url": "https://user:pass@relay.example.com/v2/enqueue"
            }),
        ),
        (
            "whitespace in api_url",
            json!({
                "type": "pagerduty",
                "routing_key": VALID_PD_KEY,
                "api_url": "https://relay.example.com/v2/enqueue\n"
            }),
        ),
        (
            "out of range port in api_url",
            json!({
                "type": "pagerduty",
                "routing_key": VALID_PD_KEY,
                "api_url": "https://relay.example.com:65536/v2/enqueue"
            }),
        ),
        (
            "multibyte unicode across scheme byte boundaries 7 and 8",
            json!({
                "type": "pagerduty",
                "routing_key": VALID_PD_KEY,
                "api_url": "éééé"
            }),
        ),
        (
            "4-byte emoji across scheme byte boundary 7",
            json!({
                "type": "pagerduty",
                "routing_key": VALID_PD_KEY,
                "api_url": "🔥🔥🔥"
            }),
        ),
        (
            "overlong custom routing_key (>256 chars)",
            json!({
                "type": "pagerduty",
                "routing_key": "a".repeat(257),
                "api_url": "https://relay.example.com/v2/enqueue"
            }),
        ),
        (
            "explicit native US api_url with short key",
            json!({
                "type": "pagerduty",
                "routing_key": "short-key",
                "api_url": "https://events.pagerduty.com/v2/enqueue"
            }),
        ),
        (
            "C1 control char in api_url",
            json!({
                "type": "pagerduty",
                "routing_key": VALID_PD_KEY,
                "api_url": "https://relay.example.com/v2/\u{009f}enqueue"
            }),
        ),
        (
            "empty source",
            json!({
                "type": "pagerduty",
                "routing_key": VALID_PD_KEY,
                "source": ""
            }),
        ),
        (
            "unknown key",
            json!({
                "type": "pagerduty",
                "routing_key": VALID_PD_KEY,
                "webhook_url": "https://hooks.slack.com/x"
            }),
        ),
    ] {
        let err =
            parse_channels(&json!({"pd": def})).expect_err(&format!("expected failure for {desc}"));
        assert!(!err.is_empty(), "{desc}");
    }
}

#[test]
fn pagerduty_payload_shapes_severity_mapping_truncation_and_resolve_contract() {
    let ch = PagerDutyChannel::new(
        "pd",
        &json!({
            "type": "pagerduty",
            "routing_key": VALID_PD_KEY,
            "component": "gateway",
            "group": "edge",
            "class": "availability"
        }),
    )
    .unwrap();

    // Trigger payload
    let trigger = ch
        .build_payload(&sample_notification(EventAction::Trigger))
        .unwrap();
    assert_eq!(trigger["routing_key"], VALID_PD_KEY);
    assert_eq!(trigger["event_action"], "trigger");
    assert_eq!(
        trigger["dedup_key"],
        "pa1-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );
    assert_eq!(
        trigger["payload"]["summary"],
        "[ALERT] proxy_5xx on api-gateway"
    );
    assert_eq!(trigger["payload"]["source"], "api-gateway");
    assert_eq!(trigger["payload"]["severity"], "error");
    assert_eq!(trigger["payload"]["component"], "gateway");
    assert_eq!(trigger["payload"]["group"], "edge");
    assert_eq!(trigger["payload"]["class"], "availability");
    assert_eq!(trigger["payload"]["custom_details"]["namespace"], "ferrum");
    assert_eq!(
        trigger["payload"]["custom_details"]["fields"]["Rule"],
        "proxy_5xx"
    );

    // Severity mapping across all 5 levels
    for (sev, expected) in [
        (Severity::Critical, "critical"),
        (Severity::High, "error"),
        (Severity::Medium, "warning"),
        (Severity::Low, "warning"),
        (Severity::Info, "info"),
    ] {
        let n = Notification::builder("t")
            .severity(sev)
            .event_action(EventAction::Trigger)
            .build();
        let p = ch.build_payload(&n).unwrap();
        assert_eq!(p["payload"]["severity"], expected);
    }

    // UTF-8 safe summary truncation (<= 1024 chars) and oversized dedup_key hashing (<= 255 chars)
    let long_title = "é".repeat(1200);
    let long_key = "k".repeat(400);
    let n_long_trigger = Notification::builder(long_title.clone())
        .event_action(EventAction::Trigger)
        .dedup_key(long_key.clone())
        .build();
    let n_long_resolve = Notification::builder(long_title)
        .event_action(EventAction::Resolve)
        .dedup_key(long_key)
        .build();
    let p_trig = ch.build_payload(&n_long_trigger).unwrap();
    let p_res = ch.build_payload(&n_long_resolve).unwrap();
    let summary = p_trig["payload"]["summary"].as_str().unwrap();
    assert_eq!(summary.chars().count(), 1024);
    assert!(summary.ends_with("..."));
    let dk_trig = p_trig["dedup_key"].as_str().unwrap();
    let dk_res = p_res["dedup_key"].as_str().unwrap();
    assert_eq!(dk_trig, dk_res);
    assert!(dk_trig.starts_with("pd1-"));
    assert!(dk_trig.len() <= 255);

    // Resolve payload omits `payload` block and matches dedup_key
    let resolve = ch
        .build_payload(&sample_notification(EventAction::Resolve))
        .unwrap();
    assert_eq!(resolve["event_action"], "resolve");
    assert_eq!(resolve["dedup_key"], trigger["dedup_key"]);
    assert!(resolve.get("payload").is_none());

    // Resolve without dedup_key fails permanently
    let missing_key = Notification::builder("recovered")
        .event_action(EventAction::Resolve)
        .build();
    assert!(ch.build_payload(&missing_key).is_err());
}

#[test]
fn pagerduty_enforces_512kib_serialized_payload_budget_with_multibyte_and_escapes() {
    let ch = PagerDutyChannel::new(
        "pd_big",
        &json!({
            "type": "pagerduty",
            "routing_key": VALID_PD_KEY,
            "source": "🔥".repeat(2000),
            "component": "é".repeat(2000),
            "group": "\"\\\u{0001}".repeat(1000),
            "class": "c".repeat(2000)
        }),
    )
    .unwrap();

    let mut builder = Notification::builder("🔥\"\\\u{0001}".repeat(500))
        .body("é\"\u{0001}".repeat(200_000))
        .severity(Severity::Critical)
        .event_action(EventAction::Trigger)
        .dedup_key("pa1-bounded-budget-key");
    for i in 0..300 {
        builder = builder.field(format!("field_{i}"), "🔥\"\u{0002}".repeat(1000));
    }
    let payload = ch.build_payload(&builder.build()).unwrap();
    let serialized = serde_json::to_vec(&payload).unwrap();
    assert!(
        serialized.len() <= 512 * 1024,
        "serialized payload exceeded PagerDuty 512 KiB limit: {} bytes",
        serialized.len()
    );
    // Required fields and correlation key are always preserved intact.
    assert_eq!(payload["routing_key"], VALID_PD_KEY);
    assert_eq!(payload["event_action"], "trigger");
    assert_eq!(payload["dedup_key"], "pa1-bounded-budget-key");
    assert_eq!(payload["payload"]["severity"], "critical");
    assert!(!payload["payload"]["summary"].as_str().unwrap().is_empty());
    assert!(!payload["payload"]["source"].as_str().unwrap().is_empty());
    assert!(payload["payload"]["timestamp"].as_str().is_some());
}

#[test]
fn opsgenie_parse_regions_overrides_env_lookup_and_debug_redaction() {
    let us = OpsgenieChannel::new(
        "og_us",
        &json!({
            "type": "opsgenie",
            "api_key": "og-secret-token-123"
        }),
    )
    .unwrap();
    assert_eq!(us.name(), "og_us");
    assert_eq!(us.base_url(), OPSGENIE_US_API_URL);

    let eu = OpsgenieChannel::new(
        "og_eu",
        &json!({
            "type": "opsgenie",
            "api_key": "og-secret-token-123",
            "region": "eu"
        }),
    )
    .unwrap();
    assert_eq!(eu.base_url(), OPSGENIE_EU_API_URL);

    let env_lookup = |k: &str| match k {
        "FERRUM_PLUGIN_SECRET_OG_KEY" => Ok("env-og-secret-456".to_string()),
        "FERRUM_PLUGIN_SECRET_OG_URL" => Ok("https://relay.example.com/secret-og/".to_string()),
        _ => Err(std::env::VarError::NotPresent),
    };
    let custom = OpsgenieChannel::new_with_env_lookup(
        "og_custom",
        &json!({
            "type": "opsgenie",
            "api_key_env": "FERRUM_PLUGIN_SECRET_OG_KEY",
            "api_url_env": "FERRUM_PLUGIN_SECRET_OG_URL",
            "source": "edge-gw",
            "entity": "api",
            "tags": ["prod", "edge"],
            "priority": "P2"
        }),
        &env_lookup,
    )
    .unwrap();
    // Trailing slash stripped
    assert_eq!(custom.base_url(), "https://relay.example.com/secret-og");

    let debug = format!("{custom:?}");
    assert!(!debug.contains("env-og-secret-456"), "{debug}");
    assert!(!debug.contains("secret-og"), "{debug}");
    assert!(debug.contains("[REDACTED]"), "{debug}");
}

#[test]
fn opsgenie_rejects_invalid_configs_and_header_injection() {
    let too_many_tags: Vec<String> = (0..21).map(|i| format!("t{i}")).collect();
    let overlong_tag = "a".repeat(51);
    for (desc, def) in [
        ("missing api_key", json!({"type": "opsgenie"})),
        (
            "both api_key and api_key_env",
            json!({
                "type": "opsgenie",
                "api_key": "k",
                "api_key_env": "FERRUM_PLUGIN_SECRET_OG_KEY"
            }),
        ),
        (
            "disallowed env var prefix",
            json!({
                "type": "opsgenie",
                "api_key_env": "PATH"
            }),
        ),
        (
            "crlf in api_key",
            json!({
                "type": "opsgenie",
                "api_key": "secret\r\nX-Injected: 1"
            }),
        ),
        (
            "space in api_key",
            json!({
                "type": "opsgenie",
                "api_key": "secret token"
            }),
        ),
        (
            "api_url with query",
            json!({
                "type": "opsgenie",
                "api_key": "secret",
                "api_url": "https://relay.example.com/og?x=1"
            }),
        ),
        (
            "api_url with fragment",
            json!({
                "type": "opsgenie",
                "api_key": "secret",
                "api_url": "https://relay.example.com/og#frag"
            }),
        ),
        (
            "multibyte unicode api_url does not panic",
            json!({
                "type": "opsgenie",
                "api_key": "secret",
                "api_url": "éééé"
            }),
        ),
        (
            "whitespace inside bracketed ipv6 api_url",
            json!({
                "type": "opsgenie",
                "api_key": "secret",
                "api_url": "https://[::1 ]:8443"
            }),
        ),
        (
            "C1 control char in api_url",
            json!({
                "type": "opsgenie",
                "api_key": "secret",
                "api_url": "https://relay.example.com/\u{009f}og"
            }),
        ),
        (
            "invalid priority",
            json!({
                "type": "opsgenie",
                "api_key": "secret",
                "priority": "P0"
            }),
        ),
        (
            "too many tags",
            json!({
                "type": "opsgenie",
                "api_key": "secret",
                "tags": too_many_tags
            }),
        ),
        (
            "empty tag",
            json!({
                "type": "opsgenie",
                "api_key": "secret",
                "tags": [""]
            }),
        ),
        (
            "overlong tag",
            json!({
                "type": "opsgenie",
                "api_key": "secret",
                "tags": [overlong_tag]
            }),
        ),
        (
            "unknown key",
            json!({
                "type": "opsgenie",
                "api_key": "secret",
                "routing_key": "wrong-channel"
            }),
        ),
    ] {
        let err =
            parse_channels(&json!({"og": def})).expect_err(&format!("expected failure for {desc}"));
        assert!(!err.contains("secret\r\n"), "must not echo api_key: {err}");
    }
}

#[test]
fn opsgenie_request_shapes_encoding_truncation_and_bounds() {
    let ch = OpsgenieChannel::new(
        "og",
        &json!({
            "type": "opsgenie",
            "api_key": "og-key-123",
            "tags": ["edge", "prod"]
        }),
    )
    .unwrap();

    // Trigger request
    let (url, payload) = ch
        .build_request(&sample_notification(EventAction::Trigger))
        .unwrap();
    assert_eq!(url, "https://api.opsgenie.com/v2/alerts");
    assert_eq!(payload["message"], "[ALERT] proxy_5xx on api-gateway");
    assert_eq!(
        payload["alias"],
        "pa1-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );
    assert_eq!(payload["priority"], "P2");
    assert_eq!(payload["source"], "proxy_alerts:proxy_5xx");
    assert_eq!(payload["entity"], "api-gateway");
    assert_eq!(payload["tags"], json!(["edge", "prod"]));
    assert_eq!(payload["details"]["Rule"], "proxy_5xx");
    assert_eq!(payload["details"]["namespace"], "ferrum");

    // UTF-8 safe 130-char message truncation + details size bound
    let mut builder = Notification::builder("🔥".repeat(200))
        .body("x".repeat(20_000))
        .event_action(EventAction::Trigger)
        .dedup_key("team/prod?alert#1 50%");
    for i in 0..80 {
        builder = builder.field(format!("field_{i}"), "v".repeat(200));
    }
    let big_n = builder.build();
    let (_, big_payload) = ch.build_request(&big_n).unwrap();
    let msg = big_payload["message"].as_str().unwrap();
    assert_eq!(msg.chars().count(), 130);
    assert!(msg.ends_with("..."));
    let desc = big_payload["description"].as_str().unwrap();
    assert_eq!(desc.chars().count(), 15_000);
    let details_json = serde_json::to_string(&big_payload["details"]).unwrap();
    assert!(
        details_json.len() <= 7_500,
        "details must stay bounded: {} bytes",
        details_json.len()
    );

    // Resolve URL percent-encodes reserved characters in alias so path/query cannot be smuggled
    let mut resolve_special = big_n;
    resolve_special.event_action = EventAction::Resolve;
    let (close_url, close_payload) = ch.build_request(&resolve_special).unwrap();
    assert_eq!(
        close_url,
        "https://api.opsgenie.com/v2/alerts/team%2Fprod%3Falert%231%2050%25/close?identifierType=alias"
    );
    assert!(close_payload["note"].as_str().unwrap().len() <= 25_000);

    // Resolve without dedup_key fails permanently
    let missing_key = Notification::builder("recovered")
        .event_action(EventAction::Resolve)
        .build();
    assert!(ch.build_request(&missing_key).is_err());
}

#[test]
fn opsgenie_dot_segment_aliases_hash_consistently_and_preserve_close_path() {
    let ch = OpsgenieChannel::new(
        "og_dots",
        &json!({
            "type": "opsgenie",
            "api_key": "og-key-123"
        }),
    )
    .unwrap();

    for dot_alias in [".", ".."] {
        let trigger = Notification::builder("alert")
            .event_action(EventAction::Trigger)
            .dedup_key(dot_alias)
            .build();
        let resolve = Notification::builder("recovered")
            .event_action(EventAction::Resolve)
            .dedup_key(dot_alias)
            .build();

        let (_, trig_body) = ch.build_request(&trigger).unwrap();
        let (close_url, _) = ch.build_request(&resolve).unwrap();
        let hashed = trig_body["alias"].as_str().unwrap();
        assert!(hashed.starts_with("og1-"), "got {hashed}");

        let parsed = url::Url::parse(&close_url).unwrap();
        assert_eq!(parsed.path(), format!("/v2/alerts/{hashed}/close"));
        assert_eq!(parsed.query(), Some("identifierType=alias"));
    }
}

#[tokio::test]
async fn pagerduty_and_opsgenie_classify_egress_denial_as_permanent_without_retries() {
    let channels = parse_channels(&json!({
        "pd_denied": {
            "type": "pagerduty",
            "routing_key": "relay-key",
            "api_url": "http://169.254.169.254/v2/enqueue"
        },
        "og_denied": {
            "type": "opsgenie",
            "api_key": "og-key-123",
            "api_url": "http://169.254.169.254"
        }
    }))
    .unwrap();

    let public_only_http = PluginHttpClient::default_with_backend_allow_ips(
        BackendEgressPolicy::from_allow_ips(BackendAllowIps::Public),
    );
    let trigger = Arc::new(sample_notification(EventAction::Trigger));
    let extras = Arc::new(HashMap::new());

    for (name, expected_kind) in [("pd_denied", "pagerduty"), ("og_denied", "opsgenie")] {
        let ch = Arc::clone(&channels[name]);
        let attempt = ch
            .dispatch_classified(&trigger, &extras, &public_only_http)
            .await;
        match attempt {
            DeliveryAttempt::Failed { class, message } => {
                assert_eq!(
                    class,
                    FailureClass::Permanent,
                    "{expected_kind} egress denial must be permanent: {message}"
                );
            }
            other => panic!("expected permanent failure for {expected_kind}, got {other:?}"),
        }

        // Through dispatch_one with retries enabled, egress denial still fails
        // permanently without consuming retries or counting as transient.
        let metrics = Arc::new(DeliveryMetrics::new());
        let generation = DispatchGeneration::with_metrics(Arc::clone(&metrics));
        let sem = Arc::new(Semaphore::new(1));
        assert!(dispatch_one(
            Arc::clone(&trigger),
            Arc::clone(&extras),
            ch,
            Arc::clone(&sem),
            public_only_http.clone(),
            generation,
            DeliveryRetryPolicy {
                max_retries: 3,
                ..DeliveryRetryPolicy::DEFAULT
            },
            "egress_test",
            None,
        ));
        let _permit = sem.acquire().await.unwrap();
        let snap = metrics.channel_snapshot(expected_kind);
        assert_eq!(snap.attempted, 1);
        assert_eq!(snap.failed_permanent, 1);
        assert_eq!(snap.failed_transient, 0);
        assert_eq!(snap.succeeded, 0);
    }
}

#[tokio::test]
async fn pagerduty_and_opsgenie_end_to_end_wire_delivery_and_metrics() {
    let (pd_addr, pd_captured, pd_server) = spawn_capture_server(vec![
        (202, r#"{"status":"success"}"#),
        (202, r#"{"status":"success"}"#),
    ])
    .await;
    let (og_addr, og_captured, og_server) = spawn_capture_server(vec![
        (202, r#"{"result":"Request will be processed"}"#),
        (202, r#"{"result":"Request will be processed"}"#),
        (403, r#"{"message":"forbidden"}"#),
    ])
    .await;

    let channels = parse_channels(&json!({
        "pd": {
            "type": "pagerduty",
            "routing_key": "pd-wire-secret",
            "api_url": format!("http://{pd_addr}/v2/enqueue")
        },
        "og": {
            "type": "opsgenie",
            "api_key": "og-wire-secret",
            "api_url": format!("http://{og_addr}")
        }
    }))
    .unwrap();

    let pd = Arc::clone(&channels["pd"]);
    let og = Arc::clone(&channels["og"]);
    assert_eq!(pd.kind(), "pagerduty");
    assert_eq!(og.kind(), "opsgenie");
    assert_eq!(pd.warmup_hostnames(), vec!["127.0.0.1".to_string()]);
    assert_eq!(og.warmup_hostnames(), vec!["127.0.0.1".to_string()]);

    let http = PluginHttpClient::default();
    let trigger = Arc::new(sample_notification(EventAction::Trigger));
    let resolve = Arc::new(sample_notification(EventAction::Resolve));
    let extras = Arc::new(HashMap::new());
    let sem = Arc::new(Semaphore::new(4));
    let metrics = Arc::new(DeliveryMetrics::new());
    let generation = DispatchGeneration::with_metrics(Arc::clone(&metrics));
    let retry = DeliveryRetryPolicy {
        max_retries: 0,
        ..DeliveryRetryPolicy::DEFAULT
    };

    // Dispatch Trigger + Resolve to PagerDuty via dispatch_one with isolated metrics
    for n in [Arc::clone(&trigger), Arc::clone(&resolve)] {
        assert!(dispatch_one(
            n,
            Arc::clone(&extras),
            Arc::clone(&pd),
            Arc::clone(&sem),
            http.clone(),
            Arc::clone(&generation),
            retry,
            "test_pd",
            None,
        ));
    }

    // Dispatch Trigger + Resolve to Opsgenie via dispatch_one with isolated metrics
    for n in [Arc::clone(&trigger), Arc::clone(&resolve)] {
        assert!(dispatch_one(
            n,
            Arc::clone(&extras),
            Arc::clone(&og),
            Arc::clone(&sem),
            http.clone(),
            Arc::clone(&generation),
            retry,
            "test_og",
            None,
        ));
    }

    // Wait for both servers to receive all expected requests and for permits to return
    pd_server.await.unwrap();
    let _all_permits = sem.acquire_many(4).await.unwrap();

    // Also test permanent 403 classification directly on Opsgenie
    let attempt = og.dispatch_classified(&trigger, &extras, &http).await;
    match attempt {
        DeliveryAttempt::Failed { class, message } => {
            assert_eq!(class, FailureClass::Permanent);
            assert!(!message.contains("og-wire-secret"), "{message}");
            assert!(message.contains("403"), "{message}");
        }
        other => panic!("expected permanent failure, got {other:?}"),
    }

    og_server.await.unwrap();

    let pd_reqs = pd_captured.lock().unwrap().clone();
    assert_eq!(pd_reqs.len(), 2);
    assert!(
        pd_reqs
            .iter()
            .all(|r| r.method == "POST" && r.target == "/v2/enqueue")
    );
    let pd_actions: Vec<&str> = pd_reqs
        .iter()
        .map(|r| r.body["event_action"].as_str().unwrap())
        .collect();
    assert!(pd_actions.contains(&"trigger"));
    assert!(pd_actions.contains(&"resolve"));
    assert_eq!(pd_reqs[0].body["dedup_key"], pd_reqs[1].body["dedup_key"]);

    let og_reqs = og_captured.lock().unwrap().clone();
    assert_eq!(og_reqs.len(), 3);
    assert!(
        og_reqs
            .iter()
            .all(|r| r.headers.get("authorization").map(String::as_str)
                == Some("GenieKey og-wire-secret"))
    );
    assert!(og_reqs.iter().any(|r| r.target == "/v2/alerts"));
    assert!(og_reqs.iter().any(|r| {
        r.target == "/v2/alerts/pa1-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/close?identifierType=alias"
    }));

    let snap = metrics.snapshot();
    assert_eq!(snap.for_channel("pagerduty").succeeded, 2);
    assert_eq!(snap.for_channel("pagerduty").attempted, 2);
    assert_eq!(snap.for_channel("opsgenie").succeeded, 2);
    assert_eq!(snap.for_channel("opsgenie").attempted, 2);
}

#[test]
fn notification_field_constructor_preserved_for_pagerduty_and_opsgenie() {
    let n = Notification::builder("check")
        .event_action(EventAction::Info)
        .fields(vec![NotificationField::new("Key", "Val")])
        .build();
    let pd = PagerDutyChannel::new(
        "pd",
        &json!({"type": "pagerduty", "routing_key": VALID_PD_KEY}),
    )
    .unwrap();
    let p = pd.build_payload(&n).unwrap();
    assert_eq!(p["event_action"], "trigger");
    assert_eq!(p["payload"]["custom_details"]["fields"]["Key"], "Val");
    assert!(p.get("dedup_key").is_none());
}
