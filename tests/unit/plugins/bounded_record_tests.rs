//! Records larger than a log sink accepts are shortened, not dropped.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ferrum_edge::logging::bounded_record::{MIN_SHORTENED_RECORD_BYTES, TRUNCATED_FIELDS_KEY};
use ferrum_edge::logging::non_blocking::EnqueueResult;
use ferrum_edge::logging::{NonBlockingOptions, NonBlockingSink, SinkName};
use ferrum_edge::plugins::utils::byte_budget::serialize_bounded_record;
use ferrum_edge::plugins::{StreamTransactionSummary, TransactionSummary};
use serde::Serialize;
use serde_json::{Value, json};

use super::plugin_utils::{
    create_test_stream_transaction_summary, create_test_transaction_summary,
};

const DEFAULT_LIMIT: usize = 65_536;

fn long_request_summary() -> TransactionSummary {
    let quotes = "\"".repeat(16_384);
    let mut summary = create_test_transaction_summary();
    summary.request_path = format!("/orders/{quotes}");
    summary.backend_target = Some(format!("http://backend:3000/orders/{quotes}"));
    summary.request_user_agent = Some(quotes);
    summary
}

fn bounded<T: Serialize + ?Sized>(value: &T, limit: usize) -> Value {
    let bytes = serialize_bounded_record(value, limit)
        .expect("record serializes")
        .expect("record is kept");
    assert!(bytes.len() <= limit, "{} > {limit}", bytes.len());
    serde_json::from_slice(&bytes).expect("a shortened record is valid JSON")
}

fn text<'a>(record: &'a Value, field: &str) -> &'a str {
    record[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} is a string: {record}"))
}

fn assert_request_is_identified(record: &Value) {
    assert_eq!(record["namespace"], "ferrum");
    assert_eq!(record["client_ip"], "127.0.0.1");
    assert_eq!(record["consumer_username"], "testuser");
    assert_eq!(record["http_method"], "GET");
    assert_eq!(record["proxy_id"], "test-proxy");
    assert_eq!(record["response_status_code"], 200);
    assert_eq!(record["latency_total_ms"], 100.0);
    assert!(text(record, "request_path").starts_with("/orders/\""));
}

#[test]
fn a_record_within_the_limit_is_unchanged() {
    let summary = create_test_transaction_summary();
    let expected = serde_json::to_vec(&summary).expect("summary serializes");
    for limit in [expected.len(), DEFAULT_LIMIT] {
        let bytes = serialize_bounded_record(&summary, limit).expect("record serializes");
        assert_eq!(bytes.as_ref(), Some(&expected));
    }

    let shortened = bounded(&summary, expected.len() - 1);
    assert!(shortened.get(TRUNCATED_FIELDS_KEY).is_some());
}

#[test]
fn a_long_request_keeps_identity_route_status_and_timing() {
    let record = bounded(&long_request_summary(), DEFAULT_LIMIT);

    assert_request_is_identified(&record);
    assert_eq!(
        record[TRUNCATED_FIELDS_KEY],
        json!(["request_path", "backend_target", "request_user_agent"])
    );
    assert!(
        text(&record, "request_user_agent")
            .chars()
            .all(|c| c == '"')
    );
    assert!(record.get("metadata").is_some());
}

#[test]
fn the_smallest_configurable_limit_still_identifies_the_request() {
    let record = bounded(&long_request_summary(), 1_024);

    assert_request_is_identified(&record);
    let cut = record[TRUNCATED_FIELDS_KEY]
        .as_array()
        .expect("the marker is a list");
    for field in ["request_path", "backend_target", "request_user_agent"] {
        assert!(cut.contains(&json!(field)), "{field} is not in {cut:?}");
    }
}

#[test]
fn a_long_stream_record_is_shortened() {
    let summary = StreamTransactionSummary {
        connection_error: Some("e".repeat(DEFAULT_LIMIT)),
        ..create_test_stream_transaction_summary()
    };
    let record = bounded(&summary, DEFAULT_LIMIT);

    assert_eq!(record["proxy_id"], summary.proxy_id);
    assert_eq!(record["client_ip"], summary.client_ip);
    assert_eq!(record["duration_ms"], summary.duration_ms);
    assert_eq!(record[TRUNCATED_FIELDS_KEY], json!(["connection_error"]));
}

#[derive(Serialize)]
struct Record {
    status: u16,
    path: String,
    metadata: BTreeMap<String, String>,
    tags: Vec<String>,
}

#[test]
fn entries_that_no_longer_fit_are_left_out_of_a_nested_object() {
    let record = Record {
        status: 200,
        path: "/orders".to_string(),
        metadata: (0..100)
            .map(|index| (format!("key-{index:03}"), "v".repeat(1_000)))
            .collect(),
        tags: vec!["a".to_string(), "b".to_string()],
    };
    let shortened = bounded(&record, 32_768);

    assert_eq!(shortened["status"], 200);
    assert_eq!(shortened["path"], "/orders");
    let metadata = shortened["metadata"].as_object().expect("metadata object");
    assert!((20..100).contains(&metadata.len()), "{}", metadata.len());
    assert_eq!(metadata["key-000"], "v".repeat(1_000));
    assert_eq!(shortened["tags"], json!(["a", "b"]));
    assert_eq!(shortened[TRUNCATED_FIELDS_KEY], json!(["metadata"]));
}

#[test]
fn every_limit_yields_valid_json_or_no_record() {
    let mixed = "a\"\\\n\u{1}é漢😀".repeat(40);
    let record = Record {
        status: 503,
        path: mixed.clone(),
        metadata: (0..10)
            .map(|index| (format!("k\"é{index}"), mixed.clone()))
            .collect(),
        tags: vec![mixed.clone(); 5],
    };
    for limit in (0..600).chain((600..4_096).step_by(37)) {
        let bytes = serialize_bounded_record(&record, limit).expect("record serializes");
        if limit < MIN_SHORTENED_RECORD_BYTES {
            assert!(bytes.is_none(), "limit {limit}");
            continue;
        }
        let shortened = bounded(&record, limit);
        assert_eq!(shortened["status"], 503, "limit {limit}");
        let path = text(&shortened, "path");
        assert!(!path.is_empty() && mixed.starts_with(path), "limit {limit}");
        assert_eq!(shortened[TRUNCATED_FIELDS_KEY][0], "path");
    }
}

#[test]
fn the_marker_stays_bounded_and_unique() {
    let mut fields = BTreeMap::new();
    fields.insert("a".to_string(), "kept".to_string());
    fields.insert("b".repeat(1_000), "long key".to_string());
    for index in 0..500 {
        fields.insert(format!("field-{index:03}"), "v".repeat(5_000));
    }
    let bytes = serialize_bounded_record(&fields, DEFAULT_LIMIT)
        .expect("record serializes")
        .expect("record is kept");
    let line = String::from_utf8(bytes).expect("UTF-8");
    assert_eq!(
        line.matches(&format!("\"{TRUNCATED_FIELDS_KEY}\":"))
            .count(),
        1
    );

    let record: Value = serde_json::from_str(&line).expect("valid JSON");
    assert_eq!(record["a"], "kept");
    assert!(record.get("b".repeat(1_000)).is_none());
    let cut = record[TRUNCATED_FIELDS_KEY]
        .as_array()
        .expect("the marker is a list");
    assert_eq!(cut.first(), Some(&json!("field-000")));
    assert_eq!(cut.last(), Some(&json!("...")));

    let own_marker = BTreeMap::from([
        ("path", "v".repeat(DEFAULT_LIMIT)),
        (TRUNCATED_FIELDS_KEY, "own value".to_string()),
    ]);
    let record = bounded(&own_marker, DEFAULT_LIMIT);
    assert_eq!(
        record[TRUNCATED_FIELDS_KEY],
        json!(["path", TRUNCATED_FIELDS_KEY])
    );
}

#[test]
fn a_value_without_room_for_the_marker_is_not_shortened() {
    for value in [
        json!("x".repeat(DEFAULT_LIMIT)),
        json!([{ "path": "x".repeat(DEFAULT_LIMIT) }]),
    ] {
        let bytes = serialize_bounded_record(&value, DEFAULT_LIMIT).expect("value serializes");
        assert!(bytes.is_none());
    }
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn the_stdout_sink_writes_a_shortened_line() {
    let output = Captured::default();
    let (sink, mut guard) = NonBlockingSink::spawn(
        SinkName::Stdout,
        output.clone(),
        NonBlockingOptions {
            record_capacity: 8,
            byte_capacity: 8 * DEFAULT_LIMIT,
            max_record_bytes: DEFAULT_LIMIT,
            shutdown_timeout: Duration::from_secs(5),
        },
    )
    .expect("sink starts");

    let ordinary = create_test_transaction_summary();
    for summary in [&long_request_summary(), &ordinary] {
        assert_eq!(
            sink.try_write_json(summary).expect("record serializes"),
            EnqueueResult::Queued
        );
    }
    assert!(guard.shutdown());
    let snapshot = sink.snapshot();
    assert_eq!(snapshot.accepted_records_total, 2);
    assert_eq!(snapshot.oversized_dropped_records_total, 0);
    assert_eq!(snapshot.reserved_bytes, 0);

    let written = String::from_utf8(output.0.lock().unwrap().clone()).expect("UTF-8");
    let lines: Vec<&str> = written.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].len() < DEFAULT_LIMIT);
    let shortened: Value = serde_json::from_str(lines[0]).expect("valid JSON");
    assert_request_is_identified(&shortened);
    assert_eq!(
        shortened[TRUNCATED_FIELDS_KEY],
        json!(["request_path", "backend_target", "request_user_agent"])
    );
    assert_eq!(
        lines[1],
        serde_json::to_string(&ordinary).expect("summary serializes")
    );
}
