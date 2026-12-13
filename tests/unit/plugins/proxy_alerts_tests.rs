//! Tests for the `proxy_alerts` plugin.
//!
//! Coverage:
//! - Config validation (empty channels/rules, unknown channel refs, range
//!   checks per rule type, severity strings, error class strings,
//!   grpc_statuses 0..=16 / OTHER).
//! - Bucketed sliding-window correctness (record/snapshot under synthetic
//!   `now_ms`).
//! - Cooldown gate per `(rule_id, proxy_id, channel_id)`.
//! - Recovery state machine transitions (Healthy → Active → Recovering →
//!   Healthy / Recovering → Active flap).
//! - Lifecycle retention: prune removed proxies, expire cooldown rows, drop
//!   terminal Healthy recovery state, and clear inherited ID-reuse state.
//! - gRPC terminal-status count/rate rules across buffered, streamed,
//!   trailers-only, H2/H3, and gateway-rejection summary shapes.
//! - Plugin construction wires everything end-to-end.

use ferrum_edge::plugins::proxy_alerts::ProxyAlerts;
use ferrum_edge::plugins::proxy_alerts::config::QuietHourWindow;
use ferrum_edge::plugins::proxy_alerts::cooldown::{
    CooldownGate, LifecycleOutcome, RecoveryGate, RuleState,
};
use ferrum_edge::plugins::proxy_alerts::rules::SampleInput;
use ferrum_edge::plugins::proxy_alerts::windows::{
    BucketedCounter, BucketedLatencyHistogram, RuleWindowSpec, WindowKind, WindowStore,
};
use ferrum_edge::plugins::utils::http_client::PluginHttpClient;
use ferrum_edge::plugins::{
    ALL_PROTOCOLS, Direction, Plugin, PluginFailurePolicy, StreamTransactionSummary,
    TransactionSummary, WsDisconnectContext, plugin_failure_policy,
};
use ferrum_edge::proxy::tcp_proxy::StreamIoSide;
use ferrum_edge::retry::ErrorClass;
use ferrum_edge::time_compat::UtcTimestamp;
use serde_json::json;

fn http_client() -> PluginHttpClient {
    PluginHttpClient::default()
}

fn parse_config(
    config: &serde_json::Value,
) -> Result<ferrum_edge::plugins::proxy_alerts::config::ProxyAlertsConfig, String> {
    ferrum_edge::plugins::proxy_alerts::config::ProxyAlertsConfig::parse(
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        config,
    )
}

fn minimal_config() -> serde_json::Value {
    json!({
        "channels": {
            "ops_slack": {
                "type": "slack",
                "webhook_url": "https://hooks.slack.com/services/x/y/z"
            }
        },
        "rules": [
            {
                "name": "proxy_5xx",
                "type": "error_rate",
                "status_codes": [500, 502, 503],
                "window_seconds": 60,
                "threshold_percent": 5.0,
                "min_request_count": 10,
                "channels": ["ops_slack"]
            }
        ]
    })
}

#[test]
fn configured_proxy_alerts_remains_optional_fail_open() {
    assert_eq!(
        plugin_failure_policy("proxy_alerts"),
        Some(PluginFailurePolicy::OptionalFailOpen)
    );
}

// ----------------------------------------------- Construction / config validation

#[test]
fn rejects_non_object_config() {
    let err = ProxyAlerts::new(&json!([]), http_client()).unwrap_err();
    assert!(err.contains("must be an object"), "got: {err}");
}

#[test]
fn rejects_missing_channels() {
    let err = ProxyAlerts::new(&json!({ "rules": [] }), http_client()).unwrap_err();
    assert!(err.contains("`channels` is required"), "got: {err}");
}

#[test]
fn rejects_empty_channels() {
    let err = ProxyAlerts::new(
        &json!({
            "channels": {},
            "rules": []
        }),
        http_client(),
    )
    .unwrap_err();
    assert!(err.contains("at least one channel"), "got: {err}");
}

#[test]
fn rejects_missing_rules() {
    let err = ProxyAlerts::new(
        &json!({
            "channels": {
                "ops_slack": {
                    "type": "slack",
                    "webhook_url": "https://hooks.slack.com/x"
                }
            }
        }),
        http_client(),
    )
    .unwrap_err();
    assert!(err.contains("`rules` is required"), "got: {err}");
}

#[test]
fn rejects_empty_rules_array() {
    let err = ProxyAlerts::new(
        &json!({
            "channels": {
                "ops_slack": {
                    "type": "slack",
                    "webhook_url": "https://hooks.slack.com/x"
                }
            },
            "rules": []
        }),
        http_client(),
    )
    .unwrap_err();
    assert!(err.contains("at least one rule"), "got: {err}");
}

#[test]
fn rejects_config_with_only_disabled_draft_rules() {
    let err = ProxyAlerts::new(
        &json!({
            "channels": {
                "ops_slack": {
                    "type": "slack",
                    "webhook_url": "https://hooks.slack.com/x"
                }
            },
            "rules": [{
                "enabled": false,
                "unknown_draft_field": true
            }]
        }),
        http_client(),
    )
    .unwrap_err();
    assert!(err.contains("no rules left to evaluate"), "got: {err}");
}

#[test]
fn rejects_unknown_channel_reference() {
    let mut cfg = minimal_config();
    cfg["rules"][0]["channels"] = json!(["does_not_exist"]);
    let err = ProxyAlerts::new(&cfg, http_client()).unwrap_err();
    assert!(err.contains("unknown channel"), "got: {err}");
}

#[test]
fn rejects_duplicate_rule_name() {
    let cfg = json!({
        "channels": {
            "c": { "type": "slack", "webhook_url": "https://hooks.slack.com/x" }
        },
        "rules": [
            {
                "name": "r1", "type": "error_rate", "status_codes": [500],
                "threshold_percent": 5.0, "channels": ["c"]
            },
            {
                "name": "r1", "type": "error_rate", "status_codes": [500],
                "threshold_percent": 5.0, "channels": ["c"]
            }
        ]
    });
    let err = ProxyAlerts::new(&cfg, http_client()).unwrap_err();
    assert!(err.contains("duplicate rule name"), "got: {err}");
}

#[test]
fn disabled_malformed_rules_are_skipped_before_validation() {
    let cfg = json!({
        "channels": {
            "c": { "type": "slack", "webhook_url": "https://hooks.slack.com/x" }
        },
        "rules": [
            {
                "enabled": false,
                "type": "totally_unknown"
            },
            {
                "name": "active", "type": "error_rate", "status_codes": [500],
                "threshold_percent": 5.0, "channels": ["c"]
            }
        ]
    });
    ProxyAlerts::new(&cfg, http_client()).unwrap();
}

#[test]
fn disabled_duplicate_rule_names_do_not_collide_with_active_rules() {
    let cfg = json!({
        "channels": {
            "c": { "type": "slack", "webhook_url": "https://hooks.slack.com/x" }
        },
        "rules": [
            {
                "name": "shared", "enabled": false, "type": "error_rate",
                "status_codes": [500], "threshold_percent": 5.0, "channels": ["c"]
            },
            {
                "name": "shared", "type": "error_rate", "status_codes": [500],
                "threshold_percent": 5.0, "channels": ["c"]
            }
        ]
    });
    ProxyAlerts::new(&cfg, http_client()).unwrap();
}

#[test]
fn rejects_window_seconds_out_of_range() {
    let mut cfg = minimal_config();
    cfg["rules"][0]["window_seconds"] = json!(2);
    let err = ProxyAlerts::new(&cfg, http_client()).unwrap_err();
    assert!(err.contains("`window_seconds` must be"), "got: {err}");
}

#[test]
fn rejects_threshold_percent_out_of_range() {
    let mut cfg = minimal_config();
    cfg["rules"][0]["threshold_percent"] = json!(150.0);
    let err = ProxyAlerts::new(&cfg, http_client()).unwrap_err();
    assert!(err.contains("`threshold_percent` must be"), "got: {err}");
}

#[test]
fn rejects_zero_threshold_percent() {
    let mut cfg = minimal_config();
    cfg["rules"][0]["threshold_percent"] = json!(0.0);
    let err = ProxyAlerts::new(&cfg, http_client()).unwrap_err();
    assert!(
        err.contains("`threshold_percent` must be in (0.0, 100.0]"),
        "got: {err}"
    );
}

#[test]
fn rule_errors_name_the_plugin_and_rule_path_once() {
    let mut missing_name = minimal_config();
    missing_name["rules"][0]
        .as_object_mut()
        .expect("rule object")
        .remove("name");
    let mut missing_type = minimal_config();
    missing_type["rules"][0]
        .as_object_mut()
        .expect("rule object")
        .remove("type");
    let mut not_object = minimal_config();
    not_object["rules"][0] = json!("proxy_5xx");
    let mut unknown_key = minimal_config();
    unknown_key["rules"][0]["thresold"] = json!(1);
    let mut bad_threshold = minimal_config();
    bad_threshold["rules"][0]["threshold_percent"] = json!(150.0);
    let mut bad_recovery = minimal_config();
    bad_recovery["rules"][0]["recovery"] = json!({"resolved_windows": 30});

    for (config, needle) in [
        (missing_name, "`name` is required"),
        (missing_type, "`type` is required"),
        (not_object, "must be an object"),
        (unknown_key, "rules[0].thresold"),
        (bad_threshold, "`threshold_percent` must be in"),
        (bad_recovery, "rules[0].recovery.resolved_windows"),
    ] {
        let err = ProxyAlerts::new(&config, http_client()).unwrap_err();
        assert!(err.contains(needle), "expected `{needle}` in: {err}");
        assert!(
            err.starts_with("proxy_alerts: `rules[0]`: "),
            "rule errors start with one plugin + rule path prefix: {err}"
        );
        assert_eq!(
            err.matches("proxy_alerts:").count(),
            1,
            "plugin prefix repeated: {err}"
        );
        assert!(!err.contains("rule[0]"), "second rule-path spelling: {err}");
    }
}

#[test]
fn channels_are_indexed_by_dense_alphabetical_id() {
    let parsed = parse_config(&json!({
        "channels": {
            "zulu": { "type": "slack", "webhook_url": "https://hooks.slack.com/z" },
            "alpha": { "type": "slack", "webhook_url": "https://hooks.slack.com/a" },
            "mike": { "type": "slack", "webhook_url": "https://hooks.slack.com/m" }
        },
        "rules": [{
            "name": "errors",
            "type": "error_rate",
            "status_codes": [500],
            "threshold_percent": 5.0,
            "channels": ["zulu", "alpha"]
        }]
    }))
    .expect("valid config");
    let names: Vec<&str> = parsed.channel_by_id.iter().map(|c| c.name()).collect();
    assert_eq!(names, ["alpha", "mike", "zulu"]);
    let rule_channels: Vec<&str> = parsed.rules[0]
        .common()
        .channel_ids
        .iter()
        .map(|id| parsed.channel_by_id[*id as usize].name())
        .collect();
    assert_eq!(rule_channels, ["zulu", "alpha"]);
}

#[test]
fn rejects_latency_threshold_above_histogram_range() {
    let cfg = json!({
        "channels": {
            "c": { "type": "slack", "webhook_url": "https://hooks.slack.com/x" }
        },
        "rules": [
            {
                "name": "too_long", "type": "latency_percentile",
                "metric": "stream_duration_ms", "percentile": 95,
                "threshold_ms": 300001, "channels": ["c"]
            }
        ]
    });
    let err = ProxyAlerts::new(&cfg, http_client()).unwrap_err();
    assert!(err.contains("`threshold_ms` must be <="), "got: {err}");
}

#[test]
fn rejects_unknown_severity() {
    let mut cfg = minimal_config();
    cfg["rules"][0]["severity"] = json!("urgent");
    let err = ProxyAlerts::new(&cfg, http_client()).unwrap_err();
    assert!(err.contains("unknown `severity`"), "got: {err}");
}

#[test]
fn rejects_unknown_error_class_in_rule() {
    let cfg = json!({
        "channels": {
            "c": { "type": "slack", "webhook_url": "https://hooks.slack.com/x" }
        },
        "rules": [
            {
                "name": "r1", "type": "error_class",
                "classes": ["timewarp"],
                "threshold_count": 5,
                "channels": ["c"]
            }
        ]
    });
    let err = ProxyAlerts::new(&cfg, http_client()).unwrap_err();
    assert!(err.contains("unknown error class"), "got: {err}");
}

#[test]
fn error_class_rules_accept_and_observe_every_runtime_label() {
    let classes = [
        ErrorClass::ConnectionTimeout,
        ErrorClass::ConnectionRefused,
        ErrorClass::ConnectionReset,
        ErrorClass::ConnectionClosed,
        ErrorClass::DnsLookupError,
        ErrorClass::TlsError,
        ErrorClass::ReadWriteTimeout,
        ErrorClass::ClientDisconnect,
        ErrorClass::ProtocolError,
        ErrorClass::ResponseBodyTooLarge,
        ErrorClass::RequestBodyTooLarge,
        ErrorClass::ConnectionPoolError,
        ErrorClass::PortExhaustion,
        ErrorClass::GracefulRemoteClose,
        ErrorClass::DispatchPolicyRejected,
        ErrorClass::RequestError,
    ];
    let labels: Vec<&str> = classes.iter().map(ErrorClass::as_str).collect();
    let parsed = parse_config(&json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [{
            "name": "runtime_errors",
            "type": "error_class",
            "classes": labels,
            "threshold_count": 1,
            "channels": ["c"]
        }]
    }))
    .expect("every runtime ErrorClass label should compile as an alert rule");

    let specs = parsed
        .rules
        .iter()
        .map(|rule| (rule.id(), rule.window_spec()))
        .collect();
    let store = WindowStore::new(specs);
    for class in classes {
        let summary = TransactionSummary {
            namespace: "ferrum".to_string(),
            proxy_id: Some("p1".to_string()),
            error_class: Some(class),
            ..TransactionSummary::default()
        };
        let observation = parsed.rules[0]
            .observe(SampleInput::Http(&summary), &store, 1_000)
            .expect("configured runtime error class should be observed");
        assert!(
            observation.breach,
            "{} should trigger the rule",
            class.as_str()
        );
    }
}

#[test]
fn rejects_invalid_quiet_hours_time() {
    let mut cfg = minimal_config();
    cfg["quiet_hours_utc"] = json!([{ "from": "25:00", "to": "06:00" }]);
    let err = ProxyAlerts::new(&cfg, http_client()).unwrap_err();
    assert!(err.contains("hour \"25\""), "got: {err}");
}

#[test]
fn rejects_non_padded_quiet_hours_time() {
    let mut cfg = minimal_config();
    cfg["quiet_hours_utc"] = json!([{ "from": "1:00", "to": "06:00" }]);
    let err = ProxyAlerts::new(&cfg, http_client()).unwrap_err();
    assert!(err.contains("expected HH:MM"), "got: {err}");
}

#[test]
fn wrapped_quiet_hours_weekday_applies_to_window_start_day() {
    let window = QuietHourWindow {
        from_minute: 23 * 60,
        to_minute: 6 * 60,
        weekdays: vec![0], // Sunday-starting windows only.
    };

    assert!(window.matches("2026-05-17T23:30:00Z".parse::<UtcTimestamp>().unwrap()));
    assert!(window.matches("2026-05-18T02:00:00Z".parse::<UtcTimestamp>().unwrap()));
    assert!(
        !window.matches("2026-05-17T02:00:00Z".parse::<UtcTimestamp>().unwrap()),
        "early Sunday belongs to Saturday night's wrapped window"
    );
    assert!(
        !window.matches("2026-05-18T23:30:00Z".parse::<UtcTimestamp>().unwrap()),
        "Monday night starts a Monday window, not a Sunday one"
    );
}

#[tokio::test]
async fn accepts_valid_minimal_config() {
    let plugin = ProxyAlerts::new(&minimal_config(), http_client()).unwrap();
    assert_eq!(plugin.name(), "proxy_alerts");
    assert_eq!(plugin.priority(), 9250);
    assert_eq!(plugin.supported_protocols(), ALL_PROTOCOLS);
    assert!(!plugin.is_authorize_plugin());
    assert_eq!(
        plugin.warmup_hostnames(),
        vec!["hooks.slack.com".to_string()]
    );
}

#[test]
fn accepts_valid_minimal_config_without_tokio_runtime() {
    let plugin = ProxyAlerts::new(&minimal_config(), http_client()).unwrap();
    assert_eq!(plugin.name(), "proxy_alerts");
}

#[test]
fn rejects_unknown_top_level_and_nested_keys_with_paths() {
    for (config, needle, expect_suggestion) in [
        (
            json!({
                "enabledd": false,
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
            "config.enabledd",
            true,
        ),
        (
            json!({
                "max_concurent_dispatches": 1,
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
            "config.max_concurent_dispatches",
            true,
        ),
        (
            json!({
                "quiet_hours_utc": [{
                    "from": "23:00",
                    "to": "06:00",
                    "weekdayss": [0]
                }],
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
            "quiet_hours_utc[0].weekdayss",
            true,
        ),
        (
            json!({
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x",
                        "channel_overide": "#low-volume"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
            "channels.ops.channel_overide",
            true,
        ),
        (
            json!({
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "cooldown_second": 3600,
                    "channels": ["ops"]
                }]
            }),
            "rules[0].cooldown_second",
            true,
        ),
        (
            json!({
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"],
                    "recovery": { "resolved_window_second": 300 }
                }]
            }),
            "rules[0].recovery.resolved_window_second",
            true,
        ),
        (
            json!({
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "threshold_count": 10,
                    "channels": ["ops"]
                }]
            }),
            "rules[0].threshold_count",
            false,
        ),
        (
            json!({
                "channels": {
                    "ops": {
                        "type": "teams",
                        "webhook_url": "https://outlook.office.com/x",
                        "channel_override": "#alerts"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "status_code_count",
                    "status_codes": [500],
                    "threshold_count": 10,
                    "channels": ["ops"]
                }]
            }),
            "channels.ops.channel_override",
            false,
        ),
    ] {
        let err = ProxyAlerts::new(&config, http_client())
            .expect_err("unknown configuration keys must fail closed");
        assert!(
            err.contains("unknown configuration key"),
            "missing unknown-key wording: {err}"
        );
        assert!(
            err.contains(needle),
            "error did not identify {needle}: {err}"
        );
        if expect_suggestion {
            assert!(
                err.contains("did you mean"),
                "typo diagnostics should include a suggestion: {err}"
            );
        }
    }
}

#[test]
fn rejects_unknown_rule_type_with_variant_fields_reports_type() {
    let cfg = json!({
        "channels": {
            "ops": {
                "type": "slack",
                "webhook_url": "https://hooks.slack.com/x"
            }
        },
        "rules": [{
            "name": "errors",
            "type": "error_ratee",
            "status_codes": [500],
            "threshold_percent": 5.0,
            "channels": ["ops"]
        }]
    });
    let err = ProxyAlerts::new(&cfg, http_client()).unwrap_err();
    assert!(
        err.contains("unknown `type` \"error_ratee\""),
        "unknown discriminator must be the primary error: {err}"
    );
    assert!(
        !err.contains("unknown configuration key"),
        "variant fields must not be mislabeled as unknown keys: {err}"
    );
}

#[test]
fn rejects_typo_required_name_and_type_keys_with_suggestions() {
    for (rule, needle) in [
        (
            json!({
                "namee": "errors",
                "type": "error_rate",
                "status_codes": [500],
                "threshold_percent": 5.0,
                "channels": ["ops"]
            }),
            "did you mean `name` instead of \"namee\"",
        ),
        (
            json!({
                "name": "errors",
                "typee": "error_rate",
                "status_codes": [500],
                "threshold_percent": 5.0,
                "channels": ["ops"]
            }),
            "did you mean `type` instead of \"typee\"",
        ),
    ] {
        let err = ProxyAlerts::new(
            &json!({
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [rule]
            }),
            http_client(),
        )
        .unwrap_err();
        assert!(
            err.contains(needle),
            "missing required-key suggestion ({needle}): {err}"
        );
    }
}

#[test]
fn accepts_enabled_false_draft_rule_with_incomplete_fields() {
    let cfg = json!({
        "channels": {
            "ops": {
                "type": "slack",
                "webhook_url": "https://hooks.slack.com/x"
            }
        },
        "rules": [
            {
                "enabled": false,
                "name": "draft",
                "type": "error_rate",
                "unknown_draft_field": true
            },
            {
                "name": "active",
                "type": "error_rate",
                "status_codes": [500],
                "threshold_percent": 5.0,
                "channels": ["ops"]
            }
        ]
    });
    let plugin = ProxyAlerts::new(&cfg, http_client()).expect("disabled drafts must be skipped");
    assert_eq!(plugin.name(), "proxy_alerts");
}

#[test]
fn rejects_malformed_optional_proxy_alerts_scalars() {
    for (config, needle) in [
        (
            json!({
                "enabled": "false",
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
            "`enabled` must be a boolean",
        ),
        (
            json!({
                "enabled": null,
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
            "`enabled` must be a boolean",
        ),
        (
            json!({
                "max_concurrent_dispatches": 0,
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
            "`max_concurrent_dispatches` must be >= 1",
        ),
        (
            json!({
                "max_concurrent_dispatches": "8",
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
            "`max_concurrent_dispatches` must be an unsigned integer",
        ),
        (
            json!({
                "max_concurrent_dispatches": null,
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
            "`max_concurrent_dispatches` must be an unsigned integer",
        ),
        (
            json!({
                "quiet_hours_utc": null,
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
            "`quiet_hours_utc` must be an array",
        ),
        (
            json!({
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "enabled": "false",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
            "`rules[0]`: `enabled` must be a boolean",
        ),
        (
            json!({
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "enabled": null,
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "channels": ["ops"]
                }]
            }),
            "`rules[0]`: `enabled` must be a boolean",
        ),
        (
            json!({
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "min_request_count": "100",
                    "channels": ["ops"]
                }]
            }),
            "`min_request_count` must be an unsigned integer",
        ),
        (
            json!({
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "latency",
                    "type": "latency_percentile",
                    "metric": "backend_total_ms",
                    "percentile": 95,
                    "threshold_ms": 1500,
                    "min_request_count": true,
                    "channels": ["ops"]
                }]
            }),
            "`min_request_count` must be an unsigned integer",
        ),
    ] {
        let err = ProxyAlerts::new(&config, http_client())
            .expect_err("malformed optional values must fail closed");
        assert!(err.contains(needle), "expected `{needle}` in error: {err}");
    }
}

#[test]
fn rejects_invalid_top_level_defaults_even_when_rules_override_them() {
    for (key, value, needle) in [
        (
            "default_cooldown_seconds",
            json!(0),
            "`default_cooldown_seconds` must be in [1, 86400]",
        ),
        (
            "default_cooldown_seconds",
            json!(86_401),
            "`default_cooldown_seconds` must be in [1, 86400]",
        ),
        (
            "default_min_request_count",
            json!(0),
            "`default_min_request_count` must be >= 1",
        ),
        (
            "default_window_seconds",
            json!(4),
            "`default_window_seconds` must be in [5, 3600]",
        ),
        (
            "default_window_seconds",
            json!(3_601),
            "`default_window_seconds` must be in [5, 3600]",
        ),
        (
            "default_resolved_window_seconds",
            json!(4),
            "`default_resolved_window_seconds` must be in [5, 86400]",
        ),
        (
            "default_resolved_window_seconds",
            json!(86_401),
            "`default_resolved_window_seconds` must be in [5, 86400]",
        ),
    ] {
        let mut config = minimal_config();
        config[key] = value;
        config["rules"][0]["cooldown_seconds"] = json!(300);
        config["rules"][0]["recovery"] = json!({"resolved_window_seconds": 300});

        let err = ProxyAlerts::new(&config, http_client())
            .expect_err("invalid unused defaults must fail admission eagerly");
        assert!(err.contains(needle), "expected `{needle}` in error: {err}");
    }
}

#[test]
fn shared_validator_rejects_malformed_optional_proxy_alerts_values() {
    let err = ferrum_edge::plugins::validate_plugin_config(
        "proxy_alerts",
        &json!({
            "enabled": "false",
            "channels": {
                "ops": {
                    "type": "slack",
                    "webhook_url": "https://hooks.slack.com/x"
                }
            },
            "rules": [{
                "name": "errors",
                "type": "error_rate",
                "status_codes": [500],
                "threshold_percent": 5.0,
                "channels": ["ops"]
            }]
        }),
    )
    .expect_err("shared validation must reject malformed enabled");
    assert!(
        err.contains("`enabled` must be a boolean"),
        "shared validator path missing: {err}"
    );
}

#[test]
fn shared_validator_rejects_unknown_proxy_alerts_keys() {
    let err = ferrum_edge::plugins::validate_plugin_config(
        "proxy_alerts",
        &json!({
            "enabledd": false,
            "channels": {
                "ops": {
                    "type": "slack",
                    "webhook_url": "https://hooks.slack.com/x"
                }
            },
            "rules": [{
                "name": "errors",
                "type": "error_rate",
                "status_codes": [500],
                "threshold_percent": 5.0,
                "channels": ["ops"]
            }]
        }),
    )
    .expect_err("shared validation must reject unknown keys");
    assert!(
        err.contains("config.enabledd"),
        "shared validator path missing: {err}"
    );
}

#[test]
fn accepts_arbitrary_channel_names_and_webhook_header_names() {
    let plugin = ProxyAlerts::new(
        &json!({
            "channels": {
                "team-alpha_42": {
                    "type": "webhook",
                    "url": "https://example.com/hooks",
                    "headers": {
                        "X-Custom-Trace": "abc",
                        "X-Routing-Key": "rk"
                    },
                    "body_template": "{\"ok\":true}"
                }
            },
            "rules": [{
                "name": "errors",
                "type": "error_rate",
                "status_codes": [500],
                "threshold_percent": 5.0,
                "channels": ["team-alpha_42"]
            }]
        }),
        http_client(),
    )
    .expect("arbitrary channel and header names must remain valid");
    assert_eq!(plugin.name(), "proxy_alerts");
}

#[tokio::test]
async fn accepts_all_rule_types() {
    let cfg = json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [
            { "name": "r1", "type": "error_rate", "status_codes": [500],
              "threshold_percent": 5.0, "channels": ["c"] },
            { "name": "r2", "type": "status_code_count", "status_codes": [401, 403],
              "threshold_count": 100, "channels": ["c"] },
            { "name": "r3", "type": "latency_percentile", "metric": "backend_total_ms",
              "percentile": 95, "threshold_ms": 1000, "channels": ["c"] },
            { "name": "r4", "type": "error_class", "classes": ["connection_refused", "tls_error"],
              "threshold_count": 10, "channels": ["c"] },
            { "name": "r5", "type": "stream_disconnect_cause", "causes": ["backend_error"],
              "threshold_count": 5, "channels": ["c"] },
            { "name": "r6", "type": "grpc_status_count", "grpc_statuses": [14, "OTHER"],
              "threshold_count": 10, "channels": ["c"] },
            { "name": "r7", "type": "grpc_status_rate", "grpc_statuses": [13, 14],
              "threshold_percent": 5.0, "min_request_count": 10, "channels": ["c"] }
        ]
    });
    let plugin = ProxyAlerts::new(&cfg, http_client()).unwrap();
    assert_eq!(plugin.name(), "proxy_alerts");
}

#[tokio::test]
async fn stream_disconnect_cause_rules_accept_every_serialized_cause() {
    // `causes` is read through `DisconnectCause`'s serde contract (#7141), so
    // every cause a stream summary can serialize is a valid rule cause.
    use ferrum_edge::plugins::DisconnectCause;
    for cause in [
        DisconnectCause::IdleTimeout,
        DisconnectCause::RecvError,
        DisconnectCause::BackendError,
        DisconnectCause::GracefulShutdown,
        DisconnectCause::GatewayPolicy,
    ] {
        let name = serde_json::to_value(cause).unwrap();
        let cfg = json!({
            "channels": {
                "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
            },
            "rules": [
                { "name": "r", "type": "stream_disconnect_cause", "causes": [name],
                  "threshold_count": 5, "channels": ["c"] }
            ]
        });
        assert!(
            ProxyAlerts::new(&cfg, http_client()).is_ok(),
            "cause {name} must be accepted"
        );
    }
    let cfg = json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [
            { "name": "r", "type": "stream_disconnect_cause", "causes": ["IdleTimeout"],
              "threshold_count": 5, "channels": ["c"] }
        ]
    });
    let error = ProxyAlerts::new(&cfg, http_client()).err().unwrap();
    assert!(error.contains("unknown disconnect cause"), "{error}");
}

#[tokio::test]
async fn websocket_disconnect_rules_opt_into_disconnect_hook() {
    let cfg = json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [
            { "name": "ws_errors", "type": "error_class", "classes": ["connection_reset"],
              "threshold_count": 1, "channels": ["c"] }
        ]
    });
    let plugin = ProxyAlerts::new(&cfg, http_client()).unwrap();
    assert!(plugin.requires_ws_disconnect_hooks());
}

#[tokio::test]
async fn http_only_rules_do_not_opt_into_websocket_disconnect_hook() {
    let plugin = ProxyAlerts::new(&minimal_config(), http_client()).unwrap();
    assert!(!plugin.requires_ws_disconnect_hooks());
}

#[test]
fn websocket_disconnect_context_feeds_stream_rules() {
    let parsed = parse_config(&json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [
            { "name": "ws_disconnects", "type": "stream_disconnect_cause",
              "causes": ["backend_error"], "threshold_count": 1, "channels": ["c"] }
        ]
    }))
    .unwrap();
    let specs = parsed
        .rules
        .iter()
        .map(|r| (r.id(), r.window_spec()))
        .collect();
    let store = WindowStore::new(specs);
    let ctx = WsDisconnectContext {
        namespace: "ferrum".to_string(),
        proxy_id: "p1".to_string(),
        proxy_lifecycle_generation: None,
        proxy_name: Some("api".to_string()),
        client_ip: "127.0.0.1".to_string(),
        backend_target: "ws://backend".to_string(),
        http_method: "GET".to_string(),
        request_path: "/".to_string(),
        handshake_status_code: 101,
        listen_port: 443,
        duration_ms: 123.0,
        frames_client_to_backend: 1,
        frames_backend_to_client: 1,
        bytes_client_to_backend: 0,
        bytes_backend_to_client: 0,
        timestamp_connected: "2026-01-01T00:00:00+00:00".to_string(),
        timestamp_disconnected: "2026-01-01T00:00:01+00:00".to_string(),
        direction: Some(Direction::BackendToClient),
        io_side: Some(StreamIoSide::Read),
        error_class: Some(ErrorClass::ConnectionReset),
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        connection_id: 0,
        metadata: Default::default(),
    };
    let observation = parsed.rules[0]
        .observe(SampleInput::WebSocket(&ctx), &store, 1_000)
        .expect("websocket sample should apply");
    assert!(observation.breach);
    assert_eq!(observation.sample_count, 1);
}

#[test]
fn websocket_disconnect_cause_distinguishes_client_write_failures() {
    let parsed = parse_config(&json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [
            { "name": "client_disconnects", "type": "stream_disconnect_cause",
              "causes": ["recv_error"], "threshold_count": 1, "channels": ["c"] },
            { "name": "backend_disconnects", "type": "stream_disconnect_cause",
              "causes": ["backend_error"], "threshold_count": 1, "channels": ["c"] }
        ]
    }))
    .unwrap();
    let specs = parsed
        .rules
        .iter()
        .map(|r| (r.id(), r.window_spec()))
        .collect();
    let store = WindowStore::new(specs);
    let ctx = WsDisconnectContext {
        namespace: "ferrum".to_string(),
        proxy_id: "p1".to_string(),
        proxy_lifecycle_generation: None,
        proxy_name: Some("api".to_string()),
        client_ip: "127.0.0.1".to_string(),
        backend_target: "ws://backend".to_string(),
        http_method: "GET".to_string(),
        request_path: "/".to_string(),
        handshake_status_code: 101,
        listen_port: 443,
        duration_ms: 123.0,
        frames_client_to_backend: 1,
        frames_backend_to_client: 0,
        bytes_client_to_backend: 0,
        bytes_backend_to_client: 0,
        timestamp_connected: "2026-01-01T00:00:00+00:00".to_string(),
        timestamp_disconnected: "2026-01-01T00:00:01+00:00".to_string(),
        direction: Some(Direction::BackendToClient),
        io_side: Some(StreamIoSide::Write),
        error_class: Some(ErrorClass::ConnectionReset),
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        connection_id: 0,
        metadata: Default::default(),
    };

    let recv_error = parsed.rules[0]
        .observe(SampleInput::WebSocket(&ctx), &store, 1_000)
        .expect("websocket sample should apply");
    let backend_error = parsed.rules[1]
        .observe(SampleInput::WebSocket(&ctx), &store, 1_000)
        .expect("websocket sample should apply");

    assert!(recv_error.breach);
    assert!(!backend_error.breach);
}

#[test]
fn http_error_class_rules_match_body_error_class_when_request_error_is_also_set() {
    let parsed = parse_config(&json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [
            { "name": "body_errors", "type": "error_class",
              "classes": ["response_body_too_large"], "threshold_count": 1, "channels": ["c"] }
        ]
    }))
    .unwrap();
    let specs = parsed
        .rules
        .iter()
        .map(|r| (r.id(), r.window_spec()))
        .collect();
    let store = WindowStore::new(specs);
    let summary = TransactionSummary {
        namespace: "ferrum".to_string(),
        proxy_id: Some("p1".to_string()),
        proxy_name: Some("api".to_string()),
        response_status_code: 502,
        error_class: Some(ErrorClass::ConnectionReset),
        body_error_class: Some(ErrorClass::ResponseBodyTooLarge),
        ..TransactionSummary::default()
    };

    let observation = parsed.rules[0]
        .observe(SampleInput::Http(&summary), &store, 1_000)
        .expect("http sample should apply");
    assert!(observation.breach);
    assert_eq!(observation.sample_count, 1);
}

#[test]
fn latency_sentinel_sample_keeps_existing_breach() {
    let parsed = parse_config(&json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [
            { "name": "slow_ws", "type": "latency_percentile",
              "metric": "stream_duration_ms", "percentile": 95,
              "threshold_ms": 1000, "min_request_count": 1, "channels": ["c"] }
        ]
    }))
    .unwrap();
    let specs = parsed
        .rules
        .iter()
        .map(|r| (r.id(), r.window_spec()))
        .collect();
    let store = WindowStore::new(specs);
    let mut ctx = WsDisconnectContext {
        namespace: "ferrum".to_string(),
        proxy_id: "p1".to_string(),
        proxy_lifecycle_generation: None,
        proxy_name: Some("api".to_string()),
        client_ip: "127.0.0.1".to_string(),
        backend_target: "ws://backend".to_string(),
        http_method: "GET".to_string(),
        request_path: "/".to_string(),
        handshake_status_code: 101,
        listen_port: 443,
        duration_ms: 1500.0,
        frames_client_to_backend: 1,
        frames_backend_to_client: 1,
        bytes_client_to_backend: 0,
        bytes_backend_to_client: 0,
        timestamp_connected: "2026-01-01T00:00:00+00:00".to_string(),
        timestamp_disconnected: "2026-01-01T00:00:01+00:00".to_string(),
        direction: None,
        io_side: None,
        error_class: None,
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        connection_id: 0,
        metadata: Default::default(),
    };
    let first = parsed.rules[0]
        .observe(SampleInput::WebSocket(&ctx), &store, 1_000)
        .expect("first sample should apply");
    assert!(first.breach);

    ctx.duration_ms = -1.0;
    let sentinel = parsed.rules[0]
        .observe(SampleInput::WebSocket(&ctx), &store, 2_000)
        .expect("sentinel sample should still return snapshot");
    assert!(sentinel.breach);
    assert_eq!(sentinel.sample_count, 1);
}

#[test]
fn latency_boundary_threshold_does_not_fire_previous_bucket() {
    let parsed = parse_config(&json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [
            { "name": "almost_too_slow", "type": "latency_percentile",
              "metric": "stream_duration_ms", "percentile": 95,
              "threshold_ms": 300000, "min_request_count": 1, "channels": ["c"] }
        ]
    }))
    .unwrap();
    let specs = parsed
        .rules
        .iter()
        .map(|r| (r.id(), r.window_spec()))
        .collect();
    let store = WindowStore::new(specs);
    let ctx = WsDisconnectContext {
        namespace: "ferrum".to_string(),
        proxy_id: "p1".to_string(),
        proxy_lifecycle_generation: None,
        proxy_name: Some("api".to_string()),
        client_ip: "127.0.0.1".to_string(),
        backend_target: "ws://backend".to_string(),
        http_method: "GET".to_string(),
        request_path: "/".to_string(),
        handshake_status_code: 101,
        listen_port: 443,
        duration_ms: 299_999.0,
        frames_client_to_backend: 1,
        frames_backend_to_client: 1,
        bytes_client_to_backend: 0,
        bytes_backend_to_client: 0,
        timestamp_connected: "2026-01-01T00:00:00+00:00".to_string(),
        timestamp_disconnected: "2026-01-01T00:00:01+00:00".to_string(),
        direction: None,
        io_side: None,
        error_class: None,
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        connection_id: 0,
        metadata: Default::default(),
    };
    let observation = parsed.rules[0]
        .observe(SampleInput::WebSocket(&ctx), &store, 1_000)
        .expect("latency sample should apply");
    assert_eq!(observation.render(&parsed.rules[0]).observed, "300000ms");
    assert!(
        !observation.breach,
        "the 300000ms bucket label covers samples below the 300000ms threshold"
    );
}

#[test]
fn latency_non_boundary_threshold_fires_within_estimated_bucket() {
    let parsed = parse_config(&json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [
            { "name": "slow_ws", "type": "latency_percentile",
              "metric": "stream_duration_ms", "percentile": 95,
              "threshold_ms": 1500, "min_request_count": 1, "channels": ["c"] }
        ]
    }))
    .unwrap();
    let specs = parsed
        .rules
        .iter()
        .map(|r| (r.id(), r.window_spec()))
        .collect();
    let store = WindowStore::new(specs);
    let ctx = WsDisconnectContext {
        namespace: "ferrum".to_string(),
        proxy_id: "p1".to_string(),
        proxy_lifecycle_generation: None,
        proxy_name: Some("api".to_string()),
        client_ip: "127.0.0.1".to_string(),
        backend_target: "ws://backend".to_string(),
        http_method: "GET".to_string(),
        request_path: "/".to_string(),
        handshake_status_code: 101,
        listen_port: 443,
        duration_ms: 2_000.0,
        frames_client_to_backend: 1,
        frames_backend_to_client: 1,
        bytes_client_to_backend: 0,
        bytes_backend_to_client: 0,
        timestamp_connected: "2026-01-01T00:00:00+00:00".to_string(),
        timestamp_disconnected: "2026-01-01T00:00:01+00:00".to_string(),
        direction: None,
        io_side: None,
        error_class: None,
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        connection_id: 0,
        metadata: Default::default(),
    };
    let observation = parsed.rules[0]
        .observe(SampleInput::WebSocket(&ctx), &store, 1_000)
        .expect("latency sample should apply");
    assert_eq!(observation.render(&parsed.rules[0]).observed, "2500ms");
    assert!(
        observation.breach,
        "a 1500ms threshold should fire when the percentile lands in the 2500ms bucket"
    );
}

#[test]
fn latency_overflow_bucket_reports_configured_max_bound() {
    let parsed = parse_config(&json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [
            { "name": "very_slow_ws", "type": "latency_percentile",
              "metric": "stream_duration_ms", "percentile": 95,
              "threshold_ms": 300000, "min_request_count": 1, "channels": ["c"] }
        ]
    }))
    .unwrap();
    let specs = parsed
        .rules
        .iter()
        .map(|r| (r.id(), r.window_spec()))
        .collect();
    let store = WindowStore::new(specs);
    let ctx = WsDisconnectContext {
        namespace: "ferrum".to_string(),
        proxy_id: "p1".to_string(),
        proxy_lifecycle_generation: None,
        proxy_name: Some("api".to_string()),
        client_ip: "127.0.0.1".to_string(),
        backend_target: "ws://backend".to_string(),
        http_method: "GET".to_string(),
        request_path: "/".to_string(),
        handshake_status_code: 101,
        listen_port: 443,
        duration_ms: 301_000.0,
        frames_client_to_backend: 1,
        frames_backend_to_client: 1,
        bytes_client_to_backend: 0,
        bytes_backend_to_client: 0,
        timestamp_connected: "2026-01-01T00:00:00+00:00".to_string(),
        timestamp_disconnected: "2026-01-01T00:00:01+00:00".to_string(),
        direction: None,
        io_side: None,
        error_class: None,
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        connection_id: 0,
        metadata: Default::default(),
    };
    let observation = parsed.rules[0]
        .observe(SampleInput::WebSocket(&ctx), &store, 1_000)
        .expect("overflow latency sample should apply");
    assert!(observation.breach);
    assert_eq!(observation.render(&parsed.rules[0]).observed, ">300000ms");
}

// -------------------------------------------------------------- BucketedCounter

#[test]
fn bucketed_counter_records_and_aggregates_within_window() {
    let counter = BucketedCounter::new(60); // 60s = 6s buckets * 10
    let base = 1_000_000u64;
    counter.record(true, base);
    counter.record(false, base + 10);
    counter.record(true, base + 1000);
    let (matched, total) = counter.snapshot(base + 1500);
    assert_eq!(matched, 2);
    assert_eq!(total, 3);
}

#[test]
fn bucketed_counter_drops_buckets_older_than_window() {
    let counter = BucketedCounter::new(10); // 10s window, 1s buckets
    let base = 1_000_000u64;
    counter.record(true, base);
    // Roll forward past the entire window. Each bucket reset clears its
    // counters individually as new tags arrive.
    let (matched_inside, total_inside) = counter.snapshot(base + 5_000);
    assert_eq!(matched_inside, 1);
    assert_eq!(total_inside, 1);
    // Record a new sample 30s later; the only currently-valid bucket is the
    // one we just wrote to (older buckets were never re-tagged so they
    // appear stale to snapshot()).
    counter.record(false, base + 30_000);
    let (matched_after, total_after) = counter.snapshot(base + 30_500);
    assert_eq!(matched_after, 0, "old matched count must drop out");
    assert_eq!(total_after, 1);
}

#[test]
fn bucketed_counter_excludes_future_bucket_after_backward_jump() {
    let counter = BucketedCounter::new(10);
    counter.record(true, 20_000);

    assert_eq!(counter.snapshot(5_000), (0, 0));
    assert_eq!(counter.snapshot(20_000), (1, 1));
}

// ----------------------------------------------- BucketedLatencyHistogram

#[test]
fn latency_histogram_estimates_p95_within_known_bucket() {
    let h = BucketedLatencyHistogram::new(60);
    let base = 2_000_000u64;
    // 100 samples: 95 small (<= 100ms) + 5 large (>= 1000ms).
    for i in 0..95 {
        h.record(50.0, base + i);
    }
    for i in 0..5 {
        h.record(1500.0, base + 95 + i);
    }
    let (p95, total) = h.percentile(95, base + 1000);
    assert_eq!(total, 100);
    // The 95th sample falls in bucket [50, 100) (95 samples at 50ms land
    // in that bucket). The estimate returned is the bucket's upper bound:
    // 100ms — i.e., "p95 is at most 100ms." This is a conservative
    // overestimate compared to the true p95 (50ms), which is the right
    // direction for alerting (slight bias against firing).
    assert_eq!(p95, Some(100.0));
}

#[test]
fn latency_histogram_returns_none_when_empty() {
    let h = BucketedLatencyHistogram::new(60);
    let (p, total) = h.percentile(95, 100);
    assert_eq!(p, None);
    assert_eq!(total, 0);
}

#[test]
fn latency_histogram_excludes_future_bucket_after_backward_jump() {
    let histogram = BucketedLatencyHistogram::new(10);
    histogram.record(50.0, 20_000);

    assert_eq!(histogram.percentile(95, 5_000), (None, 0));
    assert_eq!(histogram.percentile(95, 20_000), (Some(100.0), 1));
}

// ------------------------------------------------------------- CooldownGate

#[test]
fn cooldown_gate_first_acquire_succeeds() {
    let gate = CooldownGate::new();
    assert!(gate.try_acquire(1, "p1", 10, 60_000, 100, 0));
}

#[test]
fn cooldown_gate_blocks_within_window() {
    let gate = CooldownGate::new();
    assert!(gate.try_acquire(1, "p1", 10, 60_000, 100, 0));
    assert!(!gate.try_acquire(1, "p1", 10, 60_000, 100 + 30_000, 0));
}

#[test]
fn cooldown_gate_releases_after_window() {
    let gate = CooldownGate::new();
    assert!(gate.try_acquire(1, "p1", 10, 60_000, 100, 0));
    assert!(gate.try_acquire(1, "p1", 10, 60_000, 100 + 60_001, 0));
}

#[test]
fn stale_cooldown_release_cannot_clear_a_newer_reservation() {
    let gate = CooldownGate::new();
    assert!(gate.try_acquire(1, "p1", 10, 10, 100, 0));
    assert!(gate.try_acquire(1, "p1", 10, 10, 111, 0));

    gate.release(1, "p1", 10, 0, 100);
    assert!(
        !gate.try_acquire(1, "p1", 10, 10, 112, 0),
        "an old delivery settle must not clear the newer cooldown seat"
    );

    gate.release(1, "p1", 10, 0, 111);
    assert!(gate.try_acquire(1, "p1", 10, 10, 112, 0));
}

#[test]
fn cooldown_gate_rebases_backward_jump_and_tracks_new_epoch() {
    let gate = CooldownGate::new();
    assert!(gate.try_acquire(1, "p1", 10, 60_000, 100_000, 0));
    assert!(gate.try_acquire(1, "p1", 10, 60_000, 10_000, 0));
    assert!(!gate.try_acquire(1, "p1", 10, 60_000, 10_001, 0));
    assert!(gate.try_acquire(1, "p1", 10, 60_000, 70_000, 0));
}

#[test]
fn cooldown_gate_per_channel_independent() {
    let gate = CooldownGate::new();
    assert!(gate.try_acquire(1, "p1", 10, 60_000, 100, 0));
    // Same rule, different channel: should not be blocked.
    assert!(gate.try_acquire(1, "p1", 11, 60_000, 100 + 1, 0));
}

#[test]
fn cooldown_gate_per_proxy_independent() {
    let gate = CooldownGate::new();
    assert!(gate.try_acquire(1, "p1", 10, 60_000, 100, 0));
    assert!(gate.try_acquire(1, "p2", 10, 60_000, 100 + 1, 0));
}

#[test]
fn cooldown_gate_peek_agrees_with_acquire_and_mutates_nothing() {
    // Issue #7141: `advance_channel` asks `is_cooling` before taking a
    // dispatch permit, so a suppressed reminder of an Active incident is never
    // counted as a backpressure drop. The peek must refuse exactly when
    // `try_acquire` would, and must never arm or create a seat itself.
    let gate = CooldownGate::new();
    // Unarmed: not cooling, and peeking does not create a row.
    assert!(!gate.is_cooling(1, "p1", 10, 60_000, 100, 0));
    assert!(!gate.contains_proxy("p1"));

    assert!(gate.try_acquire(1, "p1", 10, 60_000, 100, 0));
    // Inside the window: cooling, matching a refused acquire.
    assert!(gate.is_cooling(1, "p1", 10, 60_000, 30_100, 0));
    assert!(!gate.try_acquire(1, "p1", 10, 60_000, 30_100, 0));
    // Other generation, channel, rule, or proxy: independent seats.
    assert!(!gate.is_cooling(1, "p1", 10, 60_000, 30_100, 1));
    assert!(!gate.is_cooling(1, "p1", 11, 60_000, 30_100, 0));
    assert!(!gate.is_cooling(2, "p1", 10, 60_000, 30_100, 0));
    assert!(!gate.is_cooling(1, "p2", 10, 60_000, 30_100, 0));
    // A backward clock step rebases in `try_acquire`, so it is not cooling.
    assert!(!gate.is_cooling(1, "p1", 10, 60_000, 50, 0));
    // Elapsed: not cooling, and the peek did not rearm the seat.
    assert!(!gate.is_cooling(1, "p1", 10, 60_000, 60_100, 0));
    assert!(gate.try_acquire(1, "p1", 10, 60_000, 60_100, 0));
}

// -------------------------------------------------------------- RecoveryGate

#[test]
fn recovery_healthy_to_active_emits_trigger() {
    let gate = RecoveryGate::new();
    let outcome = gate.observe(1, "p", true, 60_000, 1_000, 0);
    assert_eq!(outcome, LifecycleOutcome::Trigger);
    assert!(matches!(
        gate.current_state(1, "p", 0),
        Some(RuleState::PendingTrigger {
            reserved_at_ms: 1_000
        })
    ));
    gate.settle_trigger_success(1, "p", 0, 1_000, 1_000);
    assert_eq!(
        gate.current_state(1, "p", 0),
        Some(RuleState::Active { fired_at_ms: 1_000 })
    );
}

#[test]
fn recovery_active_to_active_returns_still_active() {
    let gate = RecoveryGate::new();
    gate.observe(1, "p", true, 60_000, 1_000, 0);
    gate.settle_trigger_success(1, "p", 0, 1_000, 1_000);
    let outcome = gate.observe(1, "p", true, 60_000, 2_000, 0);
    assert_eq!(outcome, LifecycleOutcome::StillActive);
}

#[test]
fn recovery_active_to_recovering_then_resolve() {
    let gate = RecoveryGate::new();
    gate.observe(1, "p", true, 60_000, 1_000, 0);
    gate.settle_trigger_success(1, "p", 0, 1_000, 1_000);
    let entering = gate.observe(1, "p", false, 60_000, 2_000, 0);
    assert_eq!(entering, LifecycleOutcome::EnteringRecovery);
    // Same call within recovery window: still quiet.
    let quiet = gate.observe(1, "p", false, 60_000, 30_000, 0);
    assert_eq!(quiet, LifecycleOutcome::Quiet);
    // After recovery window has elapsed (resolved_window_ms = 60_000 from
    // the EnteringRecovery timestamp 2_000): observe at 2_000 + 60_000 =
    // 62_000.
    let resolve = gate.observe(1, "p", false, 60_000, 62_000, 0);
    assert_eq!(resolve, LifecycleOutcome::Resolve);
    assert!(matches!(
        gate.current_state(1, "p", 0),
        Some(RuleState::PendingResolve { .. })
    ));
    gate.settle_resolve_success(1, "p", 0, 62_000);
    assert_eq!(gate.current_state(1, "p", 0), Some(RuleState::Healthy));
}

#[test]
fn stale_resolve_settle_cannot_commit_a_newer_pending_resolve() {
    let gate = RecoveryGate::new();

    // First incident: Trigger → Active → recovery → PendingResolve.
    assert_eq!(
        gate.observe(1, "p", true, 60_000, 1_000, 0),
        LifecycleOutcome::Trigger
    );
    gate.settle_trigger_success(1, "p", 0, 1_000, 1_000);
    assert_eq!(
        gate.observe(1, "p", false, 60_000, 2_000, 0),
        LifecycleOutcome::EnteringRecovery
    );
    assert_eq!(
        gate.observe(1, "p", false, 60_000, 62_000, 0),
        LifecycleOutcome::Resolve
    );
    assert_eq!(
        gate.current_state(1, "p", 0),
        Some(RuleState::PendingResolve {
            left_threshold_at_ms: 2_000,
            reserved_at_ms: 62_000,
        })
    );
    let old_resolve_token = 62_000u64;

    // Re-breach parks in ResolveInFlightRebreached; further samples stay Quiet
    // until that externally in-flight Resolve settles.
    assert_eq!(
        gate.observe(1, "p", true, 60_000, 62_001, 0),
        LifecycleOutcome::Reactivate
    );
    assert_eq!(
        gate.current_state(1, "p", 0),
        Some(RuleState::ResolveInFlightRebreached {
            resolve_reserved_at_ms: 62_000,
            rebreached_at_ms: 62_001,
        })
    );
    assert_eq!(
        gate.observe(1, "p", false, 60_000, 62_002, 0),
        LifecycleOutcome::Quiet
    );

    // Settle the first Resolve → compensating-trigger path.
    gate.settle_resolve_success(1, "p", 0, old_resolve_token);
    assert_eq!(
        gate.current_state(1, "p", 0),
        Some(RuleState::CompensatingTrigger {
            rebreached_at_ms: 62_001
        })
    );

    // Compensating Trigger → Active.
    assert_eq!(
        gate.observe(1, "p", true, 60_000, 63_000, 0),
        LifecycleOutcome::Trigger
    );
    assert_eq!(
        gate.current_state(1, "p", 0),
        Some(RuleState::PendingTrigger {
            reserved_at_ms: 63_000
        })
    );
    gate.settle_trigger_success(1, "p", 0, 63_000, 63_000);
    assert_eq!(
        gate.current_state(1, "p", 0),
        Some(RuleState::Active {
            fired_at_ms: 63_000
        })
    );

    // Second recovery cycle reserves a newer PendingResolve with a distinct token.
    assert_eq!(
        gate.observe(1, "p", false, 60_000, 64_000, 0),
        LifecycleOutcome::EnteringRecovery
    );
    assert_eq!(
        gate.observe(1, "p", false, 60_000, 124_000, 0),
        LifecycleOutcome::Resolve
    );
    assert_eq!(
        gate.current_state(1, "p", 0),
        Some(RuleState::PendingResolve {
            left_threshold_at_ms: 64_000,
            reserved_at_ms: 124_000,
        })
    );
    let newer_resolve_token = 124_000u64;

    // Old Resolve settle token must not commit the replacement reservation.
    gate.settle_resolve_success(1, "p", 0, old_resolve_token);
    assert_eq!(
        gate.current_state(1, "p", 0),
        Some(RuleState::PendingResolve {
            left_threshold_at_ms: 64_000,
            reserved_at_ms: 124_000,
        }),
        "the old delivery must not settle a replacement reservation"
    );

    // Matching newer token still commits Healthy.
    gate.settle_resolve_success(1, "p", 0, newer_resolve_token);
    assert_eq!(gate.current_state(1, "p", 0), Some(RuleState::Healthy));
}

#[test]
fn recovery_rebases_backward_jump_before_resolving() {
    let gate = RecoveryGate::new();
    gate.observe(1, "p", true, 60_000, 100_000, 0);
    gate.settle_trigger_success(1, "p", 0, 100_000, 100_000);
    gate.observe(1, "p", false, 60_000, 110_000, 0);

    assert_eq!(
        gate.observe(1, "p", false, 60_000, 10_000, 0),
        LifecycleOutcome::Quiet
    );
    assert_eq!(
        gate.current_state(1, "p", 0),
        Some(RuleState::Recovering {
            left_threshold_at_ms: 10_000
        })
    );
    assert_eq!(
        gate.observe(1, "p", false, 60_000, 70_000, 0),
        LifecycleOutcome::Resolve
    );
}

#[test]
fn recovery_recovering_to_active_when_breach_returns_during_window() {
    let gate = RecoveryGate::new();
    gate.observe(1, "p", true, 60_000, 1_000, 0); // PendingTrigger
    gate.settle_trigger_success(1, "p", 0, 1_000, 1_000); // Active
    gate.observe(1, "p", false, 60_000, 2_000, 0); // Recovering
    let reactivate = gate.observe(1, "p", true, 60_000, 3_000, 0);
    assert_eq!(reactivate, LifecycleOutcome::Reactivate);
    assert!(matches!(
        gate.current_state(1, "p", 0),
        Some(RuleState::Active { .. })
    ));
}

#[test]
fn recovery_disabled_when_recovery_ms_is_zero() {
    let gate = RecoveryGate::new();
    gate.observe(1, "p", true, 0, 1_000, 0);
    gate.settle_trigger_success(1, "p", 0, 1_000, 1_000);
    let below = gate.observe(1, "p", false, 0, 2_000, 0);
    assert_eq!(below, LifecycleOutcome::Quiet);
    assert_eq!(gate.current_state(1, "p", 0), Some(RuleState::Healthy));
    let next_breach = gate.observe(1, "p", true, 0, 1_000_000, 0);
    assert_eq!(next_breach, LifecycleOutcome::Trigger);
}

// ----------------------------------------- Lifecycle retain / bounded history

#[test]
fn cooldown_retain_proxies_drops_removed_proxy_rows() {
    let gate = CooldownGate::new();
    assert!(gate.try_acquire(1, "gone", 10, 60_000, 100, 0));
    assert!(gate.try_acquire(1, "keep", 10, 60_000, 100, 0));
    gate.retain_proxies(&std::collections::HashMap::from([("keep", 0)]));
    assert!(!gate.contains_proxy("gone"));
    assert!(gate.contains_proxy("keep"));
    // Removed proxy must not inherit the old cooldown after ID reuse.
    assert!(gate.try_acquire(1, "gone", 10, 60_000, 100 + 1, 0));
}

#[test]
fn recovery_retain_proxies_drops_removed_proxy_rows() {
    let gate = RecoveryGate::new();
    gate.observe(1, "gone", true, 60_000, 1_000, 0);
    gate.settle_trigger_success(1, "gone", 0, 1_000, 1_000);
    gate.observe(1, "keep", true, 60_000, 1_000, 0);
    gate.settle_trigger_success(1, "keep", 0, 1_000, 1_000);
    gate.retain_proxies(&std::collections::HashMap::from([("keep", 0)]));
    assert_eq!(gate.current_state(1, "gone", 0), None);
    assert!(matches!(
        gate.current_state(1, "keep", 0),
        Some(RuleState::Active { .. })
    ));
    assert_eq!(
        gate.observe(1, "gone", true, 60_000, 2_000, 0),
        LifecycleOutcome::Trigger,
        "recreated proxy ID must start Healthy rather than inherit Active"
    );
}

#[test]
fn cooldown_evict_stale_drops_expired_timestamps() {
    let gate = CooldownGate::new();
    assert!(gate.try_acquire(1, "p1", 10, 60_000, 100, 0));
    gate.evict_stale(100 + 60_000, 60_000);
    assert!(!gate.contains_proxy("p1"));
}

#[test]
fn cooldown_evict_stale_drops_future_timestamp_after_backward_jump() {
    let gate = CooldownGate::new();
    assert!(gate.try_acquire(1, "p1", 10, 60_000, 100_000, 0));
    gate.evict_stale(10_000, 60_000);
    assert!(!gate.contains_proxy("p1"));
}

#[test]
fn window_evict_stale_drops_future_record_after_backward_jump() {
    let store = WindowStore::new(std::collections::HashMap::from([(
        1,
        RuleWindowSpec {
            window_seconds: 10,
            kind: WindowKind::Counter,
        },
    )]));
    store.record_count(1, "p1", 0, true, 100_000);

    store.evict_stale(10_000, 60_000);
    assert!(!store.contains_proxy("p1"));
}

#[test]
fn recovery_evict_resolved_drops_only_healthy_rows() {
    let gate = RecoveryGate::new();
    gate.observe(1, "active", true, 60_000, 1_000, 0);
    gate.settle_trigger_success(1, "active", 0, 1_000, 1_000);
    gate.observe(1, "resolved", true, 60_000, 1_000, 0);
    gate.settle_trigger_success(1, "resolved", 0, 1_000, 1_000);
    gate.observe(1, "resolved", false, 0, 2_000, 0); // Active → Healthy when recovery_ms=0
    assert_eq!(
        gate.current_state(1, "resolved", 0),
        Some(RuleState::Healthy)
    );
    gate.evict_resolved();
    assert_eq!(gate.current_state(1, "resolved", 0), None);
    assert!(matches!(
        gate.current_state(1, "active", 0),
        Some(RuleState::Active { .. })
    ));
}

#[test]
fn proxy_alerts_retain_proxies_clears_all_lifecycle_stores() {
    let plugin = ProxyAlerts::new(&minimal_config(), http_client()).unwrap();
    plugin.seed_lifecycle_state_for_test("gone", 1);
    plugin.seed_lifecycle_state_for_test("keep", 1);
    assert!(plugin.has_lifecycle_state_for_test("gone"));
    assert!(plugin.has_lifecycle_state_for_test("keep"));

    plugin.retain_proxies(&std::collections::HashMap::from([("keep", 1)]));

    assert!(!plugin.has_lifecycle_state_for_test("gone"));
    assert!(plugin.has_lifecycle_state_for_test("keep"));
}

#[tokio::test]
async fn old_generation_sample_cannot_repopulate_after_removal() {
    // Lifecycle identity is namespace-qualified (`namespace|id`), so the
    // seed/publish/check keys carry the summary's namespace.
    let plugin = ProxyAlerts::new(&minimal_config(), http_client()).unwrap();
    plugin.retain_proxies(&std::collections::HashMap::from([
        ("ferrum|p1", 1),
        ("ferrum|p2", 1),
    ]));
    plugin.seed_lifecycle_state_for_test("ferrum|p1", 1);
    assert!(plugin.has_lifecycle_state_for_test("ferrum|p1"));

    // Removal publish retires p1 rows and disarms generation 1.
    plugin.retain_proxies(&std::collections::HashMap::from([("ferrum|p2", 1)]));
    assert!(!plugin.has_lifecycle_state_for_test("ferrum|p1"));

    // Old in-flight sample admitted under generation 1 finishes after retain.
    let summary = TransactionSummary {
        namespace: "ferrum".to_string(),
        proxy_id: Some("p1".to_string()),
        proxy_lifecycle_generation: Some(1),
        response_status_code: 500,
        ..TransactionSummary::default()
    };
    Plugin::log(&plugin, &summary).await;
    assert!(
        !plugin.has_lifecycle_state_for_test("ferrum|p1"),
        "old-generation completion after removal must not recreate lifecycle rows"
    );
}

#[tokio::test]
async fn old_generation_sample_cannot_inherit_after_identical_id_recreate() {
    // Namespace-qualified lifecycle identity throughout (`namespace|id`).
    let plugin = ProxyAlerts::new(&minimal_config(), http_client()).unwrap();
    plugin.retain_proxies(&std::collections::HashMap::from([("ferrum|p1", 1)]));
    plugin.seed_lifecycle_state_for_test("ferrum|p1", 1);
    assert!(plugin.has_lifecycle_state_for_test("ferrum|p1"));

    // Delete then recreate the same proxy ID with a new ownership generation.
    plugin.retain_proxies(&std::collections::HashMap::new());
    plugin.retain_proxies(&std::collections::HashMap::from([("ferrum|p1", 2)]));
    assert!(
        !plugin.has_lifecycle_state_for_test("ferrum|p1"),
        "recreate must not keep prior rows"
    );

    let stale = TransactionSummary {
        namespace: "ferrum".to_string(),
        proxy_id: Some("p1".to_string()),
        proxy_lifecycle_generation: Some(1),
        response_status_code: 500,
        ..TransactionSummary::default()
    };
    Plugin::log(&plugin, &stale).await;
    assert!(
        !plugin.has_lifecycle_state_for_test("ferrum|p1"),
        "stale generation must not write into the replacement incarnation"
    );

    let fresh = TransactionSummary {
        namespace: "ferrum".to_string(),
        proxy_id: Some("p1".to_string()),
        proxy_lifecycle_generation: Some(2),
        response_status_code: 500,
        ..TransactionSummary::default()
    };
    Plugin::log(&plugin, &fresh).await;
    // A single sample may only touch windows; seed-equivalent cooldown needs
    // breach+dispatch. Window ownership alone proves the new generation can write.
    assert!(
        plugin.has_lifecycle_state_for_generation_for_test("ferrum|p1", 2),
        "replacement generation must be able to record fresh lifecycle state"
    );
}

#[test]
fn retain_proxies_drops_generation_mismatched_same_id_rows() {
    let cooldown = CooldownGate::new();
    assert!(cooldown.try_acquire(1, "p1", 10, 60_000, 100, 1));
    cooldown.retain_proxies(&std::collections::HashMap::from([("p1", 2)]));
    assert!(
        !cooldown.contains_proxy_generation("p1", 1),
        "same-ID generation advance must retire prior cooldown ownership"
    );
    assert!(!cooldown.contains_proxy("p1"));

    let recovery = RecoveryGate::new();
    recovery.observe(1, "p1", true, 60_000, 1_000, 1);
    recovery.retain_proxies(&std::collections::HashMap::from([("p1", 2)]));
    assert_eq!(recovery.current_state(1, "p1", 1), None);
    assert!(!recovery.contains_proxy("p1"));

    let plugin = ProxyAlerts::new(&minimal_config(), http_client()).unwrap();
    plugin.retain_proxies(&std::collections::HashMap::from([("p1", 1)]));
    plugin.seed_lifecycle_state_for_test("p1", 1);
    plugin.retain_proxies(&std::collections::HashMap::from([("p1", 2)]));
    assert!(
        !plugin.has_lifecycle_state_for_generation_for_test("p1", 1),
        "generation-mismatched retain must clear prior incarnation rows"
    );
    assert!(!plugin.has_lifecycle_state_for_test("p1"));
}

#[test]
fn old_generation_direct_write_after_replacement_cannot_affect_new_generation() {
    // Explicit interleaving without timing: seed gen1, publish gen2, then write
    // under gen1 via the store API (bypassing the admission precheck) to prove
    // generation-keyed isolation for the TOCTOU race.
    let plugin = ProxyAlerts::new(&minimal_config(), http_client()).unwrap();
    plugin.retain_proxies(&std::collections::HashMap::from([("p1", 1)]));
    plugin.seed_lifecycle_state_for_test("p1", 1);
    assert!(plugin.has_lifecycle_state_for_generation_for_test("p1", 1));

    plugin.retain_proxies(&std::collections::HashMap::from([("p1", 2)]));
    assert!(
        !plugin.has_lifecycle_state_for_generation_for_test("p1", 1),
        "replacement publication must retire gen1 rows"
    );
    assert!(!plugin.has_lifecycle_state_for_generation_for_test("p1", 2));

    plugin.write_lifecycle_state_for_test("p1", 1);
    assert!(
        plugin.has_lifecycle_state_for_generation_for_test("p1", 1),
        "stale writer may create an isolated old-generation orphan"
    );
    assert!(
        !plugin.has_lifecycle_state_for_generation_for_test("p1", 2),
        "stale gen1 write must not populate replacement generation state"
    );

    // New generation begins clean and can write independently.
    plugin.write_lifecycle_state_for_test("p1", 2);
    assert!(plugin.has_lifecycle_state_for_generation_for_test("p1", 2));

    // The periodic ownership sweep must bound the isolated orphan created by
    // the stale writer without expiring the replacement's live incident.
    plugin.sweep_lifecycle_ownership_for_test();
    assert!(
        !plugin.has_lifecycle_state_for_generation_for_test("p1", 1),
        "background ownership retention must prune a late old-generation write"
    );
    assert!(
        plugin.has_lifecycle_state_for_generation_for_test("p1", 2),
        "background ownership retention must preserve current-generation state"
    );

    // Cooldown armed under gen1 must not suppress gen2.
    let cooldown = CooldownGate::new();
    assert!(cooldown.try_acquire(1, "p1", 10, 60_000, 100, 1));
    assert!(
        cooldown.try_acquire(1, "p1", 10, 60_000, 100 + 1, 2),
        "new generation must not inherit prior cooldown"
    );
}

#[test]
fn generation_stable_reload_preserves_lifecycle_state() {
    let plugin = ProxyAlerts::new(&minimal_config(), http_client()).unwrap();
    plugin.retain_proxies(&std::collections::HashMap::from([("p1", 7), ("p2", 7)]));
    plugin.seed_lifecycle_state_for_test("p1", 7);
    plugin.seed_lifecycle_state_for_test("p2", 7);
    assert!(plugin.has_lifecycle_state_for_generation_for_test("p1", 7));
    assert!(plugin.has_lifecycle_state_for_generation_for_test("p2", 7));

    // Stable reload republishes the same ownership generations.
    plugin.retain_proxies(&std::collections::HashMap::from([("p1", 7), ("p2", 7)]));
    assert!(plugin.has_lifecycle_state_for_generation_for_test("p1", 7));
    assert!(plugin.has_lifecycle_state_for_generation_for_test("p2", 7));
}

#[test]
fn absent_id_cannot_repopulate_after_armed_retain() {
    let plugin = ProxyAlerts::new(&minimal_config(), http_client()).unwrap();
    plugin.retain_proxies(&std::collections::HashMap::from([("keep", 1)]));
    plugin.write_lifecycle_state_for_test("gone", 1);
    // Direct store write can create an orphan under an absent ID, but retain
    // and the armed precheck must keep it out of the active ownership set.
    plugin.retain_proxies(&std::collections::HashMap::from([("keep", 1)]));
    assert!(!plugin.has_lifecycle_state_for_test("gone"));
}

#[test]
fn retention_serialization_keeps_latest_rows_across_stale_sweep() {
    // Deterministic serialization contract without sleeps:
    // 1. Hold the cold-path retention lock (as a commit retain would).
    // 2. Publish a newer ownership map and write current-generation rows.
    // 3. Spawn a sweep that must block until the lock is released.
    // 4. After release, the sweep loads the latest map and must preserve
    //    current-generation rows (the old race deleted them).
    let plugin = std::sync::Arc::new(ProxyAlerts::new(&minimal_config(), http_client()).unwrap());
    plugin.retain_proxies(&std::collections::HashMap::from([("p1", 1)]));
    plugin.seed_lifecycle_state_for_test("p1", 1);

    let (sweep_started_tx, sweep_started_rx) = std::sync::mpsc::channel::<()>();
    let (lock_held_tx, lock_held_rx) = std::sync::mpsc::channel::<()>();
    let plugin_sweep = std::sync::Arc::clone(&plugin);
    let sweep = std::thread::spawn(move || {
        sweep_started_tx.send(()).unwrap();
        lock_held_rx.recv().unwrap();
        plugin_sweep.sweep_lifecycle_ownership_for_test();
    });

    sweep_started_rx.recv().unwrap();
    plugin.with_retention_lock_for_test(|| {
        plugin.publish_proxy_generations_for_test(&std::collections::HashMap::from([("p1", 2)]));
        plugin.write_lifecycle_state_for_test("p1", 2);
        assert!(plugin.has_lifecycle_state_for_generation_for_test("p1", 2));
        // Sweep is waiting to enter retain; it must not be able to take the lock.
        assert!(
            !plugin.try_retention_lock_for_test(),
            "commit retention guard must serialize the background ownership sweep"
        );
        lock_held_tx.send(()).unwrap();
        // Hold the lock until the sweep is observably blocked on it. The
        // try_lock check above already proved mutual exclusion; releasing
        // after the signal lets the sweep proceed against the latest map.
    });
    sweep.join().expect("ownership sweep thread");

    assert!(
        plugin.has_lifecycle_state_for_generation_for_test("p1", 2),
        "serialized sweep must retain against the latest published map"
    );
    assert!(
        !plugin.has_lifecycle_state_for_generation_for_test("p1", 1),
        "serialized sweep may still prune the retired generation"
    );
}

#[test]
fn concurrent_commit_retain_and_sweep_preserve_final_generation() {
    let plugin = std::sync::Arc::new(ProxyAlerts::new(&minimal_config(), http_client()).unwrap());
    plugin.retain_proxies(&std::collections::HashMap::from([("p1", 1)]));
    plugin.write_lifecycle_state_for_test("p1", 1);

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
    let commit_plugin = std::sync::Arc::clone(&plugin);
    let commit_barrier = std::sync::Arc::clone(&barrier);
    let commit = std::thread::spawn(move || {
        commit_barrier.wait();
        for generation in 2u64..=32 {
            commit_plugin.retain_proxies(&std::collections::HashMap::from([("p1", generation)]));
            commit_plugin.write_lifecycle_state_for_test("p1", generation);
        }
    });
    let sweep_plugin = std::sync::Arc::clone(&plugin);
    let sweep_barrier = std::sync::Arc::clone(&barrier);
    let sweep = std::thread::spawn(move || {
        sweep_barrier.wait();
        for _ in 0..64 {
            sweep_plugin.sweep_lifecycle_ownership_for_test();
        }
    });
    barrier.wait();
    commit.join().expect("commit retain thread");
    sweep.join().expect("sweep thread");

    plugin.sweep_lifecycle_ownership_for_test();
    assert!(
        plugin.has_lifecycle_state_for_generation_for_test("p1", 32),
        "latest published generation rows must survive interleaved retain/sweep"
    );
    assert!(!plugin.has_lifecycle_state_for_generation_for_test("p1", 1));
}

#[test]
fn generation_map_shares_cooldown_atomic_across_concurrent_acquires() {
    // Compact generation storage must keep concurrent same-generation writers
    // on one AtomicU64 (no lost inserts / duplicate rows).
    let gate = std::sync::Arc::new(CooldownGate::new());
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let gate = std::sync::Arc::clone(&gate);
        let barrier = std::sync::Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            gate.try_acquire(1, "p1", 10, 60_000, 100, 7)
        }));
    }
    let successes: usize = handles
        .into_iter()
        .map(|handle| usize::from(handle.join().expect("cooldown acquire thread")))
        .sum();
    assert_eq!(
        successes, 1,
        "one shared cooldown atomic must admit exactly one acquire at now_ms=100"
    );
    assert!(gate.contains_proxy_generation("p1", 7));
    assert!(!gate.try_acquire(1, "p1", 10, 60_000, 100 + 1, 7));
}

#[test]
fn stream_duration_percentile_observes_monotonic_producer_duration() {
    // End-to-end: upstream summaries carry Instant/mono-derived duration_ms
    // even when civil-clock disconnect precedes connect (wall rollback).
    // proxy_alerts must sample that duration unchanged for stream_duration_ms.
    let parsed = parse_config(&json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [
            { "name": "slow_stream", "type": "latency_percentile",
              "metric": "stream_duration_ms", "percentile": 95,
              "threshold_ms": 1000, "min_request_count": 1, "channels": ["c"] }
        ]
    }))
    .unwrap();
    let specs = parsed
        .rules
        .iter()
        .map(|r| (r.id(), r.window_spec()))
        .collect();
    let store = WindowStore::new(specs);

    let connected = "2026-07-21T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let disconnected = connected
        .checked_sub(::time::SignedDuration::hours(1))
        .unwrap();
    let summary = StreamTransactionSummary {
        plugin_trigger_decisions: Default::default(),
        namespace: "ferrum".to_string(),
        proxy_id: "udp-1".to_string(),
        proxy_lifecycle_generation: None,
        proxy_name: Some("udp".to_string()),
        client_ip: "10.0.0.9".to_string(),
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        backend_target: "10.0.0.50:5353".to_string(),
        backend_resolved_ip: Some("10.0.0.50".to_string()),
        protocol: "udp".to_string(),
        listen_port: 5353,
        duration_ms: 1_500.0,
        bytes_sent: 32,
        bytes_received: 64,
        connection_error: None,
        error_class: None,
        disconnect_direction: None,
        disconnect_cause: None,
        timestamp_connected: connected.to_rfc3339(),
        timestamp_disconnected: disconnected.to_rfc3339(),
        sni_hostname: None,
        metadata: Default::default(),
    };

    let observation = parsed.rules[0]
        .observe(SampleInput::Stream(&summary), &store, 1_000)
        .expect("stream sample should apply");
    assert!(
        observation.breach,
        "1500ms mono duration must breach 1000ms"
    );
    assert_eq!(observation.sample_count, 1);

    // TCP-parity WebSocket sample with the same mono duration / wall skew.
    let ws = WsDisconnectContext {
        namespace: "ferrum".to_string(),
        proxy_id: "ws-1".to_string(),
        proxy_lifecycle_generation: None,
        proxy_name: Some("ws".to_string()),
        client_ip: "10.0.0.8".to_string(),
        backend_target: "ws://backend".to_string(),
        http_method: "GET".to_string(),
        request_path: "/".to_string(),
        handshake_status_code: 101,
        listen_port: 443,
        duration_ms: 1_500.0,
        frames_client_to_backend: 1,
        frames_backend_to_client: 1,
        bytes_client_to_backend: 0,
        bytes_backend_to_client: 0,
        timestamp_connected: connected.to_rfc3339(),
        timestamp_disconnected: disconnected.to_rfc3339(),
        direction: None,
        io_side: None,
        error_class: None,
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        connection_id: 0,
        metadata: Default::default(),
    };
    let ws_observation = parsed.rules[0]
        .observe(SampleInput::WebSocket(&ws), &store, 2_000)
        .expect("websocket sample should apply");
    assert!(ws_observation.breach);
    assert_eq!(ws_observation.sample_count, 1);
}

// ---------------------------------------------------- gRPC status count/rate

fn grpc_summary(
    proxy_id: &str,
    grpc_status: Option<&str>,
    streamed: bool,
    body_completed: bool,
    rejection: bool,
) -> TransactionSummary {
    let mut summary = TransactionSummary {
        namespace: "ferrum".to_string(),
        proxy_id: Some(proxy_id.to_string()),
        proxy_name: Some("grpc-api".to_string()),
        response_status_code: 200,
        response_streamed: streamed,
        body_completed,
        ..TransactionSummary::default()
    };
    summary
        .metadata
        .insert("request_protocol".to_string(), "grpc".to_string());
    if let Some(status) = grpc_status {
        summary
            .metadata
            .insert("grpc_status".to_string(), status.to_string());
    }
    if rejection {
        summary
            .metadata
            .insert("rejection_phase".to_string(), "authorize".to_string());
    }
    summary
}

#[test]
fn rejects_out_of_range_grpc_status_selector() {
    let cfg = json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [{
            "name": "bad",
            "type": "grpc_status_count",
            "grpc_statuses": [17],
            "threshold_count": 1,
            "channels": ["c"]
        }]
    });
    let err = ProxyAlerts::new(&cfg, http_client()).unwrap_err();
    assert!(
        err.contains("not in [0, 16]") && err.contains("OTHER"),
        "got: {err}"
    );
}

#[test]
fn rejects_unknown_grpc_status_selector_string() {
    let cfg = json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [{
            "name": "bad",
            "type": "grpc_status_count",
            "grpc_statuses": ["UNAVAILABLE"],
            "threshold_count": 1,
            "channels": ["c"]
        }]
    });
    let err = ProxyAlerts::new(&cfg, http_client()).unwrap_err();
    assert!(err.contains("unknown `grpc_statuses` entry"), "got: {err}");
}

#[test]
fn rejects_lowercase_other_grpc_status_selector_to_match_openapi() {
    let cfg = json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [{
            "name": "bad",
            "type": "grpc_status_count",
            "grpc_statuses": ["other"],
            "threshold_count": 1,
            "channels": ["c"]
        }]
    });
    let err = ProxyAlerts::new(&cfg, http_client()).unwrap_err();
    assert!(err.contains("unknown `grpc_statuses` entry"), "got: {err}");
}

#[test]
fn grpc_status_count_keeps_http_status_distinct_across_shapes() {
    let parsed = parse_config(&json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [{
            "name": "grpc_failures",
            "type": "grpc_status_count",
            "grpc_statuses": [14, 13, 16, "OTHER"],
            "threshold_count": 1,
            "channels": ["c"]
        }]
    }))
    .unwrap();

    for (case, status, streamed, body_completed, rejection, expect_match) in [
        ("buffered_h2_ok", Some("0"), false, true, false, false),
        (
            "buffered_h2_unavailable",
            Some("14"),
            false,
            true,
            false,
            true,
        ),
        (
            "trailers_only_internal",
            Some("13"),
            false,
            true,
            false,
            true,
        ),
        ("streamed_h2_ok", Some("0"), true, true, false, false),
        (
            "streamed_h2_unavailable",
            Some("14"),
            true,
            true,
            false,
            true,
        ),
        ("native_h3_ok", Some("0"), true, true, false, false),
        ("native_h3_internal", Some("13"), true, true, false, true),
        (
            "bridge_h3_unauthenticated",
            Some("16"),
            true,
            true,
            false,
            true,
        ),
        ("gateway_rejection", Some("16"), false, true, true, true),
        ("missing_terminal_unknown", None, true, true, false, false),
        ("malformed_other", Some("bad"), true, true, false, true),
    ] {
        let specs = parsed
            .rules
            .iter()
            .map(|r| (r.id(), r.window_spec()))
            .collect();
        let store = WindowStore::new(specs);
        let summary = grpc_summary("p1", status, streamed, body_completed, rejection);
        assert_eq!(
            summary.response_status_code, 200,
            "{case}: HTTP status must stay 200"
        );
        let expected_status = match status {
            Some(value) => value.parse::<u32>().unwrap_or(u32::MAX),
            None => 2, // missing terminal on known gRPC → UNKNOWN
        };
        assert_eq!(
            summary.grpc_status(),
            Some(expected_status),
            "{case}: authoritative grpc_status contract"
        );
        let observation = parsed.rules[0]
            .observe(SampleInput::Http(&summary), &store, 1_000)
            .expect("http/gRPC sample should apply");
        assert_eq!(
            observation.breach, expect_match,
            "{case}: breach={} expected={expect_match}",
            observation.breach
        );
        assert_eq!(
            observation.sample_count, 1,
            "{case}: every gRPC transaction counts toward the window total"
        );
        let rendered = observation.render(&parsed.rules[0]);
        assert_eq!(
            rendered.observed,
            if expect_match { "1" } else { "0" },
            "{case}: matched count"
        );
        assert!(
            rendered.reason.contains("gRPC transactions"),
            "{case}: reason should name gRPC, got {}",
            rendered.reason
        );
    }

    // Plain HTTP 500 never matches a gRPC-status selector.
    let specs = parsed
        .rules
        .iter()
        .map(|r| (r.id(), r.window_spec()))
        .collect();
    let store = WindowStore::new(specs);
    let plain = TransactionSummary {
        namespace: "ferrum".to_string(),
        proxy_id: Some("p1".to_string()),
        response_status_code: 500,
        ..TransactionSummary::default()
    };
    let plain_obs = parsed.rules[0]
        .observe(SampleInput::Http(&plain), &store, 1_000)
        .expect("plain HTTP still ages the count window");
    assert!(!plain_obs.breach);
    assert_eq!(plain_obs.sample_count, 0);
    assert!(plain.grpc_status().is_none());
}

#[test]
fn grpc_status_rate_uses_grpc_only_denominator_and_respects_min_count() {
    let parsed = parse_config(&json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [{
            "name": "grpc_error_rate",
            "type": "grpc_status_rate",
            "grpc_statuses": [14],
            "threshold_percent": 50.0,
            "min_request_count": 4,
            "channels": ["c"]
        }]
    }))
    .unwrap();
    let specs = parsed
        .rules
        .iter()
        .map(|r| (r.id(), r.window_spec()))
        .collect();
    let store = WindowStore::new(specs);

    // Three UNAVAILABLE + one OK would be 75%, but min_request_count=4 needs
    // a fourth gRPC sample before breach can fire.
    for (idx, status) in ["14", "14", "14"].into_iter().enumerate() {
        let summary = grpc_summary("p1", Some(status), idx % 2 == 0, true, false);
        let obs = parsed.rules[0]
            .observe(SampleInput::Http(&summary), &store, 1_000 + idx as u64)
            .unwrap();
        assert!(
            !obs.breach,
            "below min_request_count must not breach (sample {})",
            idx + 1
        );
    }

    // Plain HTTP must not dilute or satisfy the denominator.
    let plain = TransactionSummary {
        namespace: "ferrum".to_string(),
        proxy_id: Some("p1".to_string()),
        response_status_code: 200,
        ..TransactionSummary::default()
    };
    let after_plain = parsed.rules[0]
        .observe(SampleInput::Http(&plain), &store, 5_000)
        .unwrap();
    assert_eq!(after_plain.sample_count, 3);
    assert!(!after_plain.breach);

    let fourth = grpc_summary("p1", Some("0"), true, true, false);
    let breached = parsed.rules[0]
        .observe(SampleInput::Http(&fourth), &store, 6_000)
        .unwrap();
    assert_eq!(breached.sample_count, 4);
    assert!(
        breached.breach,
        "3/4 UNAVAILABLE (75%) must breach 50% once min_request_count is met"
    );
    let rendered = breached.render(&parsed.rules[0]);
    assert!(rendered.observed.contains('%'));
    assert!(rendered.reason.contains("3/4"));
}

#[test]
fn grpc_status_count_zero_ok_can_be_selected_explicitly() {
    let parsed = parse_config(&json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [{
            "name": "grpc_ok_spike",
            "type": "grpc_status_count",
            "grpc_statuses": [0],
            "threshold_count": 2,
            "channels": ["c"]
        }]
    }))
    .unwrap();
    let specs = parsed
        .rules
        .iter()
        .map(|r| (r.id(), r.window_spec()))
        .collect();
    let store = WindowStore::new(specs);

    let first = grpc_summary("p1", Some("0"), false, true, false);
    let obs1 = parsed.rules[0]
        .observe(SampleInput::Http(&first), &store, 1_000)
        .unwrap();
    assert!(!obs1.breach);
    assert_eq!(obs1.sample_count, 1);

    let second = grpc_summary("p1", Some("0"), true, true, false);
    let obs2 = parsed.rules[0]
        .observe(SampleInput::Http(&second), &store, 2_000)
        .unwrap();
    assert!(obs2.breach);
    assert_eq!(obs2.sample_count, 2);

    let fail = grpc_summary("p1", Some("14"), true, true, false);
    let obs3 = parsed.rules[0]
        .observe(SampleInput::Http(&fail), &store, 3_000)
        .unwrap();
    assert!(obs3.breach);
    assert_eq!(
        obs3.render(&parsed.rules[0]).observed,
        "2",
        "non-OK must not increase an OK-only matched count"
    );
    assert_eq!(
        obs3.sample_count, 3,
        "sample_count is the gRPC window total, matched or not"
    );
}

#[test]
fn grpc_status_rules_ignore_stream_and_websocket_samples() {
    let parsed = parse_config(&json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [
            {
                "name": "count",
                "type": "grpc_status_count",
                "grpc_statuses": [14],
                "threshold_count": 1,
                "channels": ["c"]
            },
            {
                "name": "rate",
                "type": "grpc_status_rate",
                "grpc_statuses": [14],
                "threshold_percent": 1.0,
                "min_request_count": 1,
                "channels": ["c"]
            }
        ]
    }))
    .unwrap();
    let specs = parsed
        .rules
        .iter()
        .map(|r| (r.id(), r.window_spec()))
        .collect();
    let store = WindowStore::new(specs);
    let stream = StreamTransactionSummary {
        plugin_trigger_decisions: Default::default(),
        namespace: "ferrum".to_string(),
        proxy_id: "tcp-1".to_string(),
        proxy_lifecycle_generation: None,
        proxy_name: Some("tcp".to_string()),
        client_ip: "10.0.0.1".to_string(),
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        backend_target: "10.0.0.2:9000".to_string(),
        backend_resolved_ip: None,
        protocol: "tcp".to_string(),
        listen_port: 9000,
        duration_ms: 10.0,
        bytes_sent: 0,
        bytes_received: 0,
        connection_error: None,
        error_class: None,
        disconnect_direction: None,
        disconnect_cause: None,
        timestamp_connected: "2026-01-01T00:00:00+00:00".to_string(),
        timestamp_disconnected: "2026-01-01T00:00:01+00:00".to_string(),
        sni_hostname: None,
        metadata: Default::default(),
    };
    assert!(
        parsed.rules[0]
            .observe(SampleInput::Stream(&stream), &store, 1_000)
            .is_none()
    );
    assert!(
        parsed.rules[1]
            .observe(SampleInput::Stream(&stream), &store, 1_000)
            .is_none()
    );
    assert!(!parsed.rules[0].observes_ws_disconnect());
    assert!(!parsed.rules[1].observes_ws_disconnect());
}

#[test]
fn grpc_status_count_trigger_and_resolve_via_recovery_gate() {
    let gate = RecoveryGate::new();
    // Trigger on breach.
    assert_eq!(
        gate.observe(1, "grpc-p", true, 60_000, 1_000, 0),
        LifecycleOutcome::Trigger
    );
    gate.settle_trigger_success(1, "grpc-p", 0, 1_000, 1_000);
    // Still active while above threshold: a reminder is reserved and, once
    // its delivery settles, the incident is Active again.
    assert_eq!(
        gate.observe(1, "grpc-p", true, 60_000, 2_000, 0),
        LifecycleOutcome::StillActive
    );
    gate.settle_trigger_success(1, "grpc-p", 0, 2_000, 2_000);
    // Drop below threshold → recovering, then resolve after quiet window.
    assert_eq!(
        gate.observe(1, "grpc-p", false, 60_000, 3_000, 0),
        LifecycleOutcome::EnteringRecovery
    );
    assert_eq!(
        gate.observe(1, "grpc-p", false, 60_000, 63_000, 0),
        LifecycleOutcome::Resolve
    );
}

#[tokio::test]
async fn grpc_status_http_only_rules_do_not_opt_into_websocket_disconnect_hook() {
    let cfg = json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [{
            "name": "grpc_failures",
            "type": "grpc_status_count",
            "grpc_statuses": [14],
            "threshold_count": 1,
            "channels": ["c"]
        }]
    });
    let plugin = ProxyAlerts::new(&cfg, http_client()).unwrap();
    assert!(!plugin.requires_ws_disconnect_hooks());
}

#[test]
fn startup_diagnostics_preserve_alert_paths_and_withhold_document_values() {
    for (quiet_hours, field, hidden) in [
        (
            json!([{"from": "'diagnostic-secret-5594`\"\\\n", "to": "08:00"}]),
            "`quiet_hours_utc[0].from`",
            "diagnostic-secret-5594",
        ),
        (
            json!([{"from": "00:00", "to": "08:00", "weekdays": [987654321]}]),
            "`quiet_hours_utc[0].weekdays`",
            "987654321",
        ),
    ] {
        let mut config = minimal_config();
        config["quiet_hours_utc"] = quiet_hours;
        let error = ProxyAlerts::new(&config, http_client()).unwrap_err();
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
        assert!(rendered.contains(field), "{rendered}");
        assert!(!rendered.contains(hidden), "{rendered}");
    }

    let mut config = minimal_config();
    config["rules"][0]["name"] = json!("'diagnostic-secret-5594`\"\\\n");
    config["rules"][0]["threshold_percent"] = json!(987654321);
    let error = ProxyAlerts::new(&config, http_client()).unwrap_err();
    let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
    assert!(
        rendered.contains("`threshold_percent` must be in"),
        "{rendered}"
    );
    assert!(!rendered.contains("diagnostic-secret-5594"), "{rendered}");
    assert!(!rendered.contains("987654321"), "{rendered}");
}

const ALERT_DIAGNOSTIC_KEYS: &[&str] = &["CallerKey5594", "987654321", "'CallerKey5594`\"\\\n"];

fn assert_rendered_alert_diagnostic(config: &serde_json::Value, visible: &[&str], hidden: &[&str]) {
    let error = ProxyAlerts::new(config, http_client())
        .expect_err("invalid alert configuration must still be rejected");
    let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
    for fragment in ["proxy_alerts"].into_iter().chain(visible.iter().copied()) {
        assert!(rendered.contains(fragment), "{rendered}");
    }
    for fragment in [
        "CallerKey5594",
        "987654321",
        "payloadKey5594",
        "payloadValue5594",
        "scalarValue5594",
        "proxy_5xx",
    ]
    .into_iter()
    .chain(hidden.iter().copied())
    {
        assert!(!rendered.contains(fragment), "{rendered}");
    }
}

#[test]
fn startup_diagnostics_preserve_second_alert_rule_context_for_every_kind() {
    for rule in [
        json!({"type": "error_rate", "status_codes": [500], "threshold_percent": 5.0}),
        json!({"type": "status_code_count", "status_codes": [500], "threshold_count": 10}),
        json!({"type": "latency_percentile", "metric": "backend_total_ms", "percentile": 95, "threshold_ms": 1000}),
        json!({"type": "error_class", "classes": ["connection_refused"], "threshold_count": 10}),
        json!({"type": "stream_disconnect_cause", "causes": ["backend_error"], "threshold_count": 10}),
        json!({"type": "grpc_status_count", "grpc_statuses": [14], "threshold_count": 10}),
        json!({"type": "grpc_status_rate", "grpc_statuses": [14], "threshold_percent": 5.0}),
    ] {
        for &key in ALERT_DIAGNOSTIC_KEYS {
            let mut second = rule.clone();
            second["name"] = json!(key);
            second["channels"] = json!(["ops_slack"]);
            let mut config = minimal_config();
            config["rules"].as_array_mut().unwrap().push(second);
            assert!(
                ProxyAlerts::new(&config, http_client()).is_ok(),
                "both rules must be valid before injecting unknown keys"
            );
            config["rules"][1][key] = json!("scalarValue5594");
            config["rules"][1]["cooldown_secons"] =
                json!({"payloadKey5594": ["payloadValue5594", 987654321]});
            assert_rendered_alert_diagnostic(
                &config,
                &[
                    "`rules[1]`",
                    "unknown configuration key(s)",
                    "did you mean `cooldown_seconds`?",
                ],
                &[key, "cooldown_secons"],
            );
        }
    }
}

#[test]
fn startup_diagnostics_preserve_second_alert_recovery_context() {
    for &key in ALERT_DIAGNOSTIC_KEYS {
        let mut config = minimal_config();
        let mut second = config["rules"][0].clone();
        second["name"] = json!(key);
        second["recovery"] = json!({"resolved_window_seconds": 300});
        config["rules"].as_array_mut().unwrap().push(second);
        assert!(
            ProxyAlerts::new(&config, http_client()).is_ok(),
            "both rules and recovery must be valid before injecting unknown keys"
        );
        config["rules"][1]["recovery"][key] = json!(["payloadValue5594"]);
        config["rules"][1]["recovery"]["resolved_window_secnds"] =
            json!({"payloadKey5594": 987654321});
        assert_rendered_alert_diagnostic(
            &config,
            &[
                "`rules[1]`: `recovery`:",
                "unknown configuration key(s)",
                "did you mean `resolved_window_seconds`?",
            ],
            &[key, "resolved_window_secnds"],
        );
    }
}

#[test]
fn startup_diagnostics_preserve_second_quiet_hours_context() {
    for &key in ALERT_DIAGNOSTIC_KEYS {
        let mut config = minimal_config();
        config["quiet_hours_utc"] = json!([
            {"from": "01:00", "to": "02:00"},
            {"from": "03:00", "to": "04:00"}
        ]);
        assert!(
            ProxyAlerts::new(&config, http_client()).is_ok(),
            "both quiet-hours entries must be valid before injecting unknown keys"
        );
        config["quiet_hours_utc"][1][key] = json!({"payloadKey5594": "payloadValue5594"});
        config["quiet_hours_utc"][1]["weekdayss"] = json!([987654321]);
        assert_rendered_alert_diagnostic(
            &config,
            &[
                "`quiet_hours_utc[1]`",
                "unknown configuration key(s)",
                "did you mean `weekdays`?",
            ],
            &[key, "weekdayss", "01:00", "03:00"],
        );
    }
}

#[test]
fn startup_diagnostics_preserve_second_rule_index_when_type_is_missing() {
    for &name in ALERT_DIAGNOSTIC_KEYS {
        for typo_payload in [
            None,
            Some(json!("scalarValue5594")),
            Some(json!({"payloadKey5594": "payloadValue5594"})),
            Some(json!([{"payloadKey5594": 987654321}])),
        ] {
            let mut config = minimal_config();
            let mut second = config["rules"][0].clone();
            second["name"] = json!(name);
            config["rules"].as_array_mut().unwrap().push(second);
            assert!(
                ProxyAlerts::new(&config, http_client()).is_ok(),
                "both rules must be valid before removing the required type"
            );
            config["rules"][1].as_object_mut().unwrap().remove("type");
            let mut visible = vec!["`rules[1]`", "`type` is required"];
            if let Some(payload) = typo_payload {
                config["rules"][1]["typee"] = payload;
                visible.push("did you mean `type` instead of");
            }
            assert_rendered_alert_diagnostic(&config, &visible, &[name, "typee"]);
        }
    }
}

#[test]
fn startup_diagnostics_preserve_second_rule_semantic_errors() {
    let marker = "'CallerKey5594`\"\\\n";
    for (field, value, reason) in [
        ("type", json!(marker), "unknown `type`"),
        ("type", json!(987654321), "`type` must be a string"),
        ("name", json!(987654321), "`name` must be a string"),
        ("name", json!(""), "`name` must not be empty"),
        ("enabled", json!(marker), "`enabled` must be a boolean"),
        (
            "threshold_percent",
            json!(987654321),
            "`threshold_percent` must be in",
        ),
        (
            "threshold_percent",
            json!(marker),
            "`threshold_percent` is required",
        ),
        ("severity", json!(marker), "unknown `severity`"),
        ("severity", json!(987654321), "`severity` must be a string"),
        ("channels", json!([marker]), "references unknown channel"),
        (
            "channels",
            json!([987654321]),
            "`channels` entries must be strings",
        ),
        (
            "channels",
            json!([]),
            "`channels` must contain at least one channel name",
        ),
        ("channels", json!(marker), "`channels` is required"),
        (
            "window_seconds",
            json!(987654321),
            "`window_seconds` must be in",
        ),
        (
            "cooldown_seconds",
            json!(987654321),
            "`cooldown_seconds` must be in",
        ),
        (
            "min_request_count",
            json!(marker),
            "`min_request_count` must be an unsigned integer",
        ),
        ("recovery", json!(marker), "`recovery` must be an object"),
        (
            "recovery",
            json!({"resolved_window_seconds": marker}),
            "`recovery.resolved_window_seconds` must be an unsigned integer",
        ),
        (
            "recovery",
            json!({"resolved_window_seconds": 987654321}),
            "`recovery.resolved_window_seconds` must be in",
        ),
        (
            "recovery",
            json!({"resolved_window_seconds": 9876543210_u64}),
            "`recovery.resolved_window_seconds` is too large for u32",
        ),
    ] {
        let mut config = minimal_config();
        let mut second = config["rules"][0].clone();
        second["name"] = json!(marker);
        config["rules"].as_array_mut().unwrap().push(second);
        assert!(ProxyAlerts::new(&config, http_client()).is_ok());
        config["rules"][1][field] = value;
        assert_rendered_alert_diagnostic(&config, &["`rules[1]`", reason], &[marker]);
    }

    for second in [json!(987654321), json!({"type": "error_rate"})] {
        let mut config = minimal_config();
        config["rules"].as_array_mut().unwrap().push(second);
        assert_rendered_alert_diagnostic(&config, &["`rules[1]`"], &[]);
    }

    let mut config = minimal_config();
    config["rules"][0]["name"] = json!(marker);
    let duplicate = config["rules"][0].clone();
    config["rules"].as_array_mut().unwrap().push(duplicate);
    assert_rendered_alert_diagnostic(
        &config,
        &[
            "`rules[1]`",
            "duplicate rule name",
            "rule names must be unique",
        ],
        &[marker],
    );
}

#[test]
fn startup_diagnostics_preserve_second_rule_threshold_errors_for_every_kind() {
    for (rule, field, value, reason) in [
        (
            json!({"type": "error_rate", "status_codes": [500], "threshold_percent": 5.0}),
            "threshold_percent",
            json!(987654321),
            "must be in",
        ),
        (
            json!({"type": "status_code_count", "status_codes": [500], "threshold_count": 10}),
            "threshold_count",
            json!(0),
            "must be > 0",
        ),
        (
            json!({"type": "latency_percentile", "metric": "backend_total_ms", "percentile": 95, "threshold_ms": 1000}),
            "threshold_ms",
            json!(987654321),
            "largest finite histogram bucket",
        ),
        (
            json!({"type": "error_class", "classes": ["connection_refused"], "threshold_count": 10}),
            "threshold_count",
            json!(0),
            "must be > 0",
        ),
        (
            json!({"type": "stream_disconnect_cause", "causes": ["backend_error"], "threshold_count": 10}),
            "threshold_count",
            json!(0),
            "must be > 0",
        ),
        (
            json!({"type": "grpc_status_count", "grpc_statuses": [14], "threshold_count": 10}),
            "threshold_count",
            json!(0),
            "must be > 0",
        ),
        (
            json!({"type": "grpc_status_rate", "grpc_statuses": [14], "threshold_percent": 5.0}),
            "threshold_percent",
            json!(987654321),
            "must be in",
        ),
    ] {
        let mut config = minimal_config();
        let mut second = rule;
        second["name"] = json!("'CallerKey5594`\"\\\n");
        second["channels"] = json!(["ops_slack"]);
        config["rules"].as_array_mut().unwrap().push(second);
        assert!(ProxyAlerts::new(&config, http_client()).is_ok());
        config["rules"][1][field] = value;
        assert_rendered_alert_diagnostic(
            &config,
            &["`rules[1]`", &format!("`{field}`"), reason],
            &[],
        );
    }
}

// ------------------------------------------- Launch-review regression coverage

fn ws_context_with_termination(
    reason: Option<&str>,
    direction: Option<Direction>,
    error_class: Option<ErrorClass>,
) -> WsDisconnectContext {
    let mut ctx = WsDisconnectContext {
        namespace: "ferrum".to_string(),
        proxy_id: "p1".to_string(),
        proxy_lifecycle_generation: None,
        proxy_name: Some("api".to_string()),
        client_ip: "127.0.0.1".to_string(),
        backend_target: "ws://backend".to_string(),
        http_method: "GET".to_string(),
        request_path: "/".to_string(),
        handshake_status_code: 101,
        listen_port: 443,
        duration_ms: 10.0,
        frames_client_to_backend: 1,
        frames_backend_to_client: 1,
        bytes_client_to_backend: 0,
        bytes_backend_to_client: 0,
        timestamp_connected: "2026-01-01T00:00:00+00:00".to_string(),
        timestamp_disconnected: "2026-01-01T00:00:01+00:00".to_string(),
        direction,
        io_side: None,
        error_class,
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        connection_id: 0,
        metadata: Default::default(),
    };
    if let Some(reason) = reason {
        ctx.metadata.insert(
            "websocket.termination_reason".to_string(),
            reason.to_string(),
        );
    }
    ctx
}

fn ws_cause_rules() -> ferrum_edge::plugins::proxy_alerts::config::ProxyAlertsConfig {
    parse_config(&json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [
            { "name": "policy_closes", "type": "stream_disconnect_cause",
              "causes": ["gateway_policy"], "threshold_count": 1, "channels": ["c"] },
            { "name": "graceful_closes", "type": "stream_disconnect_cause",
              "causes": ["graceful_shutdown"], "threshold_count": 1, "channels": ["c"] },
            { "name": "timeouts", "type": "stream_disconnect_cause",
              "causes": ["idle_timeout"], "threshold_count": 1, "channels": ["c"] }
        ]
    }))
    .unwrap()
}

/// (policy, graceful, idle_timeout) breach flags for one WebSocket disconnect.
fn ws_cause_matches(ctx: &WsDisconnectContext) -> (bool, bool, bool) {
    let parsed = ws_cause_rules();
    let specs = parsed
        .rules
        .iter()
        .map(|r| (r.id(), r.window_spec()))
        .collect();
    let store = WindowStore::new(specs);
    let breach = |idx: usize| {
        parsed.rules[idx]
            .observe(SampleInput::WebSocket(ctx), &store, 1_000)
            .expect("websocket disconnects feed stream_disconnect_cause rules")
            .breach
    };
    (breach(0), breach(1), breach(2))
}

#[test]
fn websocket_policy_terminations_match_gateway_policy_not_graceful_shutdown() {
    // Credential expiry, client-trust withdrawal, and the absolute maximum
    // lifetime close the session with a policy Close frame and no relay error.
    for reason in ["credential_expired", "trust_withdrawn", "max_lifetime"] {
        let ctx = ws_context_with_termination(Some(reason), None, None);
        assert_eq!(
            ws_cause_matches(&ctx),
            (true, false, false),
            "{reason}: a policy close must count as gateway_policy, never graceful_shutdown"
        );
        // The bounded close-delivery grace can still record a timeout for the
        // remaining half; the policy decision stays the disconnect cause.
        let grace_timeout = ws_context_with_termination(
            Some(reason),
            Some(Direction::BackendToClient),
            Some(ErrorClass::ReadWriteTimeout),
        );
        assert_eq!(
            ws_cause_matches(&grace_timeout),
            (true, false, false),
            "{reason}: a close-grace timeout must not mask the policy cause"
        );
    }
}

#[test]
fn websocket_peer_close_drain_and_timeouts_keep_their_causes() {
    for reason in [Some("normal_peer_close"), Some("drain"), None] {
        let ctx = ws_context_with_termination(reason, None, None);
        assert_eq!(
            ws_cause_matches(&ctx),
            (false, true, false),
            "{reason:?}: clean close / drain stays graceful_shutdown"
        );
    }
    let idle = ws_context_with_termination(
        Some("idle_timeout"),
        None,
        Some(ErrorClass::ReadWriteTimeout),
    );
    assert_eq!(
        ws_cause_matches(&idle),
        (false, false, true),
        "a relay read/write timeout stays idle_timeout"
    );
}

#[test]
fn count_rule_sample_count_reports_window_total_not_matched_count() {
    let parsed = parse_config(&json!({
        "channels": {
            "c": { "type": "webhook", "url": "https://example.com", "body_template": "x" }
        },
        "rules": [
            { "name": "server_errors", "type": "status_code_count",
              "status_codes": [500], "threshold_count": 2, "channels": ["c"] }
        ]
    }))
    .unwrap();
    let specs = parsed
        .rules
        .iter()
        .map(|r| (r.id(), r.window_spec()))
        .collect();
    let store = WindowStore::new(specs);
    let mut last = None;
    for (idx, status) in [200u16, 500, 200, 500, 200].into_iter().enumerate() {
        let summary = TransactionSummary {
            namespace: "ferrum".to_string(),
            proxy_id: Some("p1".to_string()),
            response_status_code: status,
            ..TransactionSummary::default()
        };
        last = parsed.rules[0].observe(SampleInput::Http(&summary), &store, 1_000 + idx as u64);
    }
    let observation = last.expect("status_code_count observes HTTP summaries");
    assert!(observation.breach);
    assert_eq!(
        observation.sample_count, 5,
        "${{sample_count}} / Samples must be the window total, as documented"
    );
    assert_eq!(observation.render(&parsed.rules[0]).observed, "2");
}

#[test]
fn reminder_trigger_holds_recovery_until_it_settles() {
    let gate = RecoveryGate::new();
    assert_eq!(
        gate.observe(1, "p", true, 5_000, 1_000, 0),
        LifecycleOutcome::Trigger
    );
    gate.settle_trigger_success(1, "p", 0, 1_000, 1_000);

    // A reminder reserves an in-flight seat instead of leaving Active in place.
    assert_eq!(
        gate.observe(1, "p", true, 5_000, 2_000, 0),
        LifecycleOutcome::StillActive
    );
    assert_eq!(
        gate.current_state(1, "p", 0),
        Some(RuleState::PendingReminder {
            fired_at_ms: 1_000,
            reserved_at_ms: 2_000,
        })
    );

    // While it is on the wire, recovery cannot start and no Resolve can be
    // reserved — however long the rule has been healthy — and a continued
    // breach does not reserve a duplicate reminder.
    for now_ms in [3_000, 60_000] {
        assert_eq!(
            gate.evaluate(1, "p", false, 5_000, now_ms, 0),
            LifecycleOutcome::Quiet
        );
        assert_eq!(
            gate.observe(1, "p", false, 5_000, now_ms, 0),
            LifecycleOutcome::Quiet,
            "a Resolve admitted now could be overtaken by the in-flight reminder"
        );
    }
    assert_eq!(
        gate.observe(1, "p", true, 5_000, 60_001, 0),
        LifecycleOutcome::Quiet
    );

    // A stale token cannot settle the seat; the matching one returns Active.
    gate.settle_trigger_success(1, "p", 0, 1_999, 1_999);
    assert!(matches!(
        gate.current_state(1, "p", 0),
        Some(RuleState::PendingReminder { .. })
    ));
    gate.settle_trigger_success(1, "p", 0, 2_000, 2_000);
    assert_eq!(
        gate.current_state(1, "p", 0),
        Some(RuleState::Active { fired_at_ms: 2_000 })
    );

    // Only now does recovery run, ending in the single Resolve.
    assert_eq!(
        gate.observe(1, "p", false, 5_000, 61_000, 0),
        LifecycleOutcome::EnteringRecovery
    );
    assert_eq!(
        gate.observe(1, "p", false, 5_000, 66_000, 0),
        LifecycleOutcome::Resolve
    );
}

#[test]
fn failed_or_unadmitted_reminder_returns_to_active_not_healthy() {
    let gate = RecoveryGate::new();
    gate.observe(1, "p", true, 5_000, 1_000, 0);
    gate.settle_trigger_success(1, "p", 0, 1_000, 1_000);

    // Failed / abandoned reminder delivery: the incident was already delivered,
    // so it stays Active (never Healthy) and recovery may proceed.
    assert_eq!(
        gate.observe(1, "p", true, 5_000, 2_000, 0),
        LifecycleOutcome::StillActive
    );
    gate.settle_trigger_failure(1, "p", 0, 2_000);
    assert_eq!(
        gate.current_state(1, "p", 0),
        Some(RuleState::Active { fired_at_ms: 1_000 })
    );

    // A reminder the dispatch path reserved but never admitted (cooldown or
    // permit lost a race) is rolled back the same way.
    assert_eq!(
        gate.observe(1, "p", true, 5_000, 3_000, 0),
        LifecycleOutcome::StillActive
    );
    gate.rollback_unadmitted_reservation(1, "p", 0, LifecycleOutcome::StillActive, 2_999);
    assert!(
        matches!(
            gate.current_state(1, "p", 0),
            Some(RuleState::PendingReminder { .. })
        ),
        "a mismatched rollback token must not clear the live reminder seat"
    );
    gate.rollback_unadmitted_reservation(1, "p", 0, LifecycleOutcome::StillActive, 3_000);
    assert_eq!(
        gate.current_state(1, "p", 0),
        Some(RuleState::Active { fired_at_ms: 1_000 })
    );
    assert_eq!(
        gate.observe(1, "p", false, 5_000, 4_000, 0),
        LifecycleOutcome::EnteringRecovery
    );
}

#[test]
fn established_window_lookups_do_not_wait_on_the_generation_writer_lock() {
    let store = std::sync::Arc::new(WindowStore::new(std::collections::HashMap::from([(
        1,
        RuleWindowSpec {
            window_seconds: 60,
            kind: WindowKind::Counter,
        },
    )])));
    // Establish the generation row (the only path that needs the writer lock).
    store.record_count(1, "ferrum|p1", 7, true, 1_000);

    let (tx, rx) = std::sync::mpsc::channel();
    let (result, reader) = store
        .with_generation_writer_lock_for_test(1, "ferrum|p1", || {
            let reader_store = std::sync::Arc::clone(&store);
            let reader = std::thread::spawn(move || {
                let fused = reader_store.record_count_and_snapshot(1, "ferrum|p1", 7, false, 1_001);
                let snapshot = reader_store.snapshot_count(1, "ferrum|p1", 7, 1_002);
                let _ = tx.send((fused, snapshot));
            });
            // Wait while still holding the writer lock: an established hit must
            // be served from the published snapshot, not queue on the mutex.
            (rx.recv_timeout(std::time::Duration::from_secs(5)), reader)
        })
        .expect("the window row was established above");
    reader.join().expect("reader thread");
    let (fused, snapshot) =
        result.expect("established record/snapshot must not block on the generation writer lock");
    assert_eq!(fused, (1, 2));
    assert_eq!(snapshot, (1, 2));
}

#[test]
fn fused_record_and_snapshot_matches_split_record_then_snapshot() {
    let specs = || {
        std::collections::HashMap::from([
            (
                1,
                RuleWindowSpec {
                    window_seconds: 10,
                    kind: WindowKind::Counter,
                },
            ),
            (
                2,
                RuleWindowSpec {
                    window_seconds: 10,
                    kind: WindowKind::Histogram,
                },
            ),
        ])
    };
    let fused = WindowStore::new(specs());
    let split = WindowStore::new(specs());
    for (idx, (matched, latency)) in [(true, 3.0), (false, 700.0), (true, 40.0), (false, 9_000.0)]
        .into_iter()
        .enumerate()
    {
        let now_ms = 1_000 + (idx as u64) * 3_000;
        split.record_count(1, "ferrum|p1", 0, matched, now_ms);
        assert_eq!(
            fused.record_count_and_snapshot(1, "ferrum|p1", 0, matched, now_ms),
            split.snapshot_count(1, "ferrum|p1", 0, now_ms)
        );
        split.record_latency(2, "ferrum|p1", 0, latency, now_ms);
        assert_eq!(
            fused.record_latency_and_percentile(2, "ferrum|p1", 0, latency, 95, now_ms),
            split.snapshot_percentile(2, "ferrum|p1", 0, 95, now_ms)
        );
    }
}

#[test]
fn incident_key_correlates_trigger_and_resolve_per_policy_rule_and_proxy() {
    use ferrum_edge::notifications::EventAction;
    use ferrum_edge::plugins::proxy_alerts::render::{
        AlertSubject, build_notification, build_webhook_vars, incident_key,
    };

    let parsed = parse_config(&minimal_config()).unwrap();
    let rule = &parsed.rules[0];
    let specs = parsed
        .rules
        .iter()
        .map(|r| (r.id(), r.window_spec()))
        .collect();
    let store = WindowStore::new(specs);
    let summary = TransactionSummary {
        namespace: "ferrum".to_string(),
        proxy_id: Some("p1".to_string()),
        proxy_name: Some("api".to_string()),
        response_status_code: 500,
        ..TransactionSummary::default()
    };
    let observation = rule
        .observe(SampleInput::Http(&summary), &store, 1_000)
        .expect("error_rate observes HTTP summaries");
    let subject = AlertSubject {
        namespace: "ferrum",
        proxy_id: Some("p1"),
        proxy_name: Some("api"),
    };
    let vars = |subject: AlertSubject<'_>, policy: &str, action: EventAction| {
        build_webhook_vars(
            rule,
            &observation,
            subject,
            policy,
            action,
            UtcTimestamp::now(),
        )
    };
    let trigger = vars(subject, "alerts-a", EventAction::Trigger);
    let resolve = vars(subject, "alerts-a", EventAction::Resolve);
    let key = trigger["incident_key"].clone();
    assert_eq!(
        key, resolve["incident_key"],
        "Resolve must close the Trigger's incident"
    );
    // Native Notification.dedup_key carries the exact same incident key so
    // PagerDuty and Opsgenie correlate Trigger and Resolve identically.
    let trigger_notif = build_notification(
        rule,
        &observation,
        subject,
        "alerts-a",
        EventAction::Trigger,
        UtcTimestamp::now(),
    );
    let resolve_notif = build_notification(
        rule,
        &observation,
        subject,
        "alerts-a",
        EventAction::Resolve,
        UtcTimestamp::now(),
    );
    assert_eq!(trigger_notif.dedup_key.as_deref(), Some(key.as_str()));
    assert_eq!(resolve_notif.dedup_key.as_deref(), Some(key.as_str()));
    assert_eq!(key, incident_key("alerts-a", "ferrum", "p1", "proxy_5xx"));
    assert_eq!(key.len(), 4 + 64);
    assert!(key.starts_with("pa1-"));
    assert!(
        key[4..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );

    // A display-name change does not move the incident.
    let renamed = AlertSubject {
        proxy_name: Some("renamed"),
        ..subject
    };
    assert_eq!(
        key,
        vars(renamed, "alerts-a", EventAction::Resolve)["incident_key"]
    );

    // Another proxy_alerts instance on the same proxy that reuses the rule
    // name is a different incident: its Resolve cannot close this one.
    assert_ne!(
        key,
        vars(subject, "alerts-b", EventAction::Resolve)["incident_key"],
        "the plugin-config identity must scope the incident key"
    );

    // Different policies, proxies, tenants, and rules are different incidents,
    // and the fields cannot collide by concatenation.
    let base = incident_key("pc", "ferrum", "p1", "r");
    assert_ne!(base, incident_key("pc2", "ferrum", "p1", "r"));
    assert_ne!(base, incident_key("pc", "ferrum", "p2", "r"));
    assert_ne!(base, incident_key("pc", "other", "p1", "r"));
    assert_ne!(base, incident_key("pc", "ferrum", "p1", "s"));
    assert_ne!(
        incident_key("pc", "a|b", "c", "r"),
        incident_key("pc", "a", "b|c", "r")
    );
    assert_ne!(
        incident_key("pcferrum", "", "p1", "r"),
        incident_key("pc", "ferrum", "p1", "r")
    );
}

#[test]
fn blank_plugin_config_id_is_rejected() {
    let err =
        ProxyAlerts::new_with_config_id(&minimal_config(), http_client(), Some("  ")).unwrap_err();
    assert!(err.contains("plugin config id"), "got: {err}");
    assert!(
        ProxyAlerts::new_with_config_id(&minimal_config(), http_client(), Some("alerts-a")).is_ok()
    );
}

#[test]
fn documented_pagerduty_examples_correlate_on_incident_key() {
    let docs = include_str!("../../../docs/proxy_alerts.md");
    assert!(
        docs.contains(r#"\"dedup_key\":\"${incident_key}\""#),
        "the PagerDuty example must send dedup_key so Resolve closes the incident"
    );
    assert!(docs.contains("| `${incident_key}` |"));
    let openapi = include_str!("../../../openapi.yaml");
    assert!(openapi.contains(r#""dedup_key":"${incident_key}""#));
}

#[test]
fn offline_instance_has_no_lifecycle_task() {
    let plugin = ProxyAlerts::new(&minimal_config(), http_client()).unwrap();
    assert_eq!(plugin.lifecycle_task_finished_for_test(), None);
}

#[tokio::test]
async fn lifecycle_task_does_not_keep_a_dropped_instance_alive() {
    let plugin = ProxyAlerts::new(&minimal_config(), http_client()).unwrap();
    assert_eq!(
        plugin.lifecycle_task_finished_for_test(),
        None,
        "construction never starts the lifecycle task"
    );
    ferrum_edge::plugins::Plugin::commit_background_tasks(&plugin);
    assert_eq!(
        plugin.lifecycle_task_finished_for_test(),
        Some(false),
        "a runtime instance owns a background lifecycle task"
    );
    let alive = plugin.core_alive_probe_for_test();
    assert!(alive());
    drop(plugin);
    assert!(
        !alive(),
        "the lifecycle task must hold only a weak handle and stop with the instance"
    );
}
