//! DOC-10: Prometheus metric contract ↔ docs ↔ representative `/metrics`
//! exposition ↔ bundled chart queries.
//!
//! Canonical inventory: `docs/prometheus_metric_contract.json`
//! Operator reference: `docs/prometheus_metrics.md`

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use ferrum_edge::k8s_controller::metrics::ControllerMetrics;
use ferrum_edge::modes::database::DatabaseDeltaPollMetrics;
use ferrum_edge::modes::mesh::config_consumer::stream_lifecycle::{
    MeshConfigStreamCredential, MeshStreamTimings, MeshStreamTracker,
};
use ferrum_edge::plugins::api_chargeback::{
    ChargebackRegistry, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_RETAINED_BYTES, InstanceScope,
};
use ferrum_edge::plugins::mesh::bpf_metrics::MeshBpfMetrics;
use ferrum_edge::plugins::mesh::prometheus_helpers;
use ferrum_edge::plugins::prometheus_metrics::MetricsRegistry;
use ferrum_edge::plugins::{StreamTransactionSummary, TransactionSummary};
use serde_json::Value;

const PROMETHEUS_METRIC_CONTRACT_JSON: &str =
    include_str!("../../../docs/prometheus_metric_contract.json");
const PROMETHEUS_METRICS_REFERENCE_MD: &str = include_str!("../../../docs/prometheus_metrics.md");
const BUNDLED_PROMETHEUS_RULE_TEMPLATE: &str =
    include_str!("../../../charts/ferrum-mesh/templates/alerts-prometheusrule.yaml");
/// The gateway chart ships its own alert set, so a family alerted on THERE is
/// just as "referenced by a bundled chart" as one alerted on in the mesh chart.
/// Scanning only the mesh file made every gateway-only alert look unreferenced.
const BUNDLED_GATEWAY_PROMETHEUS_RULE_TEMPLATE: &str =
    include_str!("../../../charts/ferrum-gateway/templates/metrics-prometheusrule.yaml");
const BUNDLED_EXTERNAL_METRIC_ALLOWLIST: &[&str] = &["apiserver_admission_webhook_rejection_count"];
const SAMPLE_SUFFIXES: &[&str] = &["_bucket", "_sum", "_count"];

const API_CHARGEBACK_FAMILIES: &[&str] = &[
    "ferrum_api_bandwidth_charges_total",
    "ferrum_api_bytes_received_total",
    "ferrum_api_bytes_sent_total",
    "ferrum_api_chargeable_calls_total",
    "ferrum_api_chargeback_dropped_charges_total",
    "ferrum_api_chargeback_identity_overflow_total",
    "ferrum_api_chargeback_registry_entries",
    "ferrum_api_chargeback_registry_max_entries",
    "ferrum_api_chargeback_registry_max_retained_bytes",
    "ferrum_api_chargeback_registry_retained_bytes",
    "ferrum_api_chargeback_uncollected_retained_entries",
    "ferrum_api_charges_total",
    "ferrum_api_stream_connection_charges_total",
    "ferrum_api_stream_connections_total",
];

#[derive(Debug, Clone)]
struct FamilyContract {
    name: String,
    metric_type: String,
    help: String,
    label_order: Vec<String>,
    labels: BTreeSet<String>,
    subsystem: String,
    bundled: String,
    emission: String,
}

#[derive(Debug)]
struct ExpositionFamily {
    help: String,
    metric_type: String,
    labels: BTreeSet<String>,
}

fn load_contract() -> BTreeMap<String, FamilyContract> {
    let value: Value =
        serde_json::from_str(PROMETHEUS_METRIC_CONTRACT_JSON).expect("contract JSON parses");
    let arr = value.as_array().expect("contract JSON is an array");
    let mut out = BTreeMap::new();
    for item in arr {
        let name = item["name"].as_str().expect("name").to_string();
        let labels = item["labels"]
            .as_array()
            .expect("labels")
            .iter()
            .map(|v| v.as_str().expect("label").to_string())
            .collect::<Vec<_>>();
        assert!(
            out.insert(
                name.clone(),
                FamilyContract {
                    name: name.clone(),
                    metric_type: item["type"].as_str().expect("type").to_string(),
                    help: item["help"].as_str().expect("help").to_string(),
                    label_order: labels.clone(),
                    labels: labels.into_iter().collect(),
                    subsystem: item["subsystem"].as_str().expect("subsystem").to_string(),
                    bundled: item["bundled"].as_str().expect("bundled").to_string(),
                    emission: item["emission"].as_str().expect("emission").to_string(),
                },
            )
            .is_none(),
            "duplicate contract family {name}"
        );
    }
    out
}

/// Normalize a metric token to its inventoried family.
///
/// Inventoried families that legitimately end in `_bucket` / `_sum` / `_count`
/// stay themselves. A suffix is stripped only when the exact name is not
/// inventoried and the stripped candidate is an inventoried histogram/summary.
fn normalize_family_name(name: &str, contract: &BTreeMap<String, FamilyContract>) -> String {
    if contract.contains_key(name) {
        return name.to_string();
    }
    for suffix in SAMPLE_SUFFIXES {
        if let Some(candidate) = name.strip_suffix(suffix)
            && let Some(fam) = contract.get(candidate)
            && (fam.metric_type == "histogram" || fam.metric_type == "summary")
        {
            return candidate.to_string();
        }
    }
    name.to_string()
}

/// Exposition-local sample → family mapping using `# TYPE` lines as inventory.
fn family_for_sample_name(name: &str, types: &BTreeMap<String, String>) -> Option<String> {
    if types.contains_key(name) {
        return Some(name.to_string());
    }
    for suffix in SAMPLE_SUFFIXES {
        if let Some(candidate) = name.strip_suffix(suffix)
            && let Some(ty) = types.get(candidate)
            && (ty == "histogram" || ty == "summary")
        {
            return Some(candidate.to_string());
        }
    }
    None
}

/// Metric name plus optional `{...}` label block, stopping before the sample value.
///
/// Spaces inside quoted label values are not treated as the value delimiter.
fn split_sample_prefix(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_' || bytes[0] == b':') {
        return None;
    }
    let mut i = 1usize;
    while i < bytes.len()
        && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b':')
    {
        i += 1;
    }

    if i < bytes.len() && bytes[i] == b'{' {
        let mut in_quote = false;
        loop {
            if i >= bytes.len() {
                panic!("malformed exposition sample line: unclosed label block: {line}");
            }
            let b = bytes[i];
            if in_quote {
                if b == b'\\' {
                    if i + 1 >= bytes.len() {
                        panic!(
                            "malformed exposition sample line: trailing escape in label value: \
                             {line}"
                        );
                    }
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    in_quote = false;
                }
                i += 1;
                continue;
            }
            match b {
                b'"' => {
                    in_quote = true;
                    i += 1;
                }
                b'}' => {
                    i += 1;
                    break;
                }
                _ => i += 1,
            }
        }
        if in_quote {
            panic!("malformed exposition sample line: unclosed label quote: {line}");
        }
    }

    if i >= bytes.len() || !bytes[i].is_ascii_whitespace() {
        panic!("malformed exposition sample line: missing value separator: {line}");
    }
    let prefix_end = i;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() {
        panic!("malformed exposition sample line: missing sample value: {line}");
    }
    Some(&line[..prefix_end])
}

fn parse_label_keys(label_body: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    let bytes = label_body.as_bytes();
    let mut i = 0usize;
    let mut first = true;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if !first {
            if bytes[i] != b',' {
                panic!("malformed exposition label block: missing comma in {label_body:?}");
            }
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                panic!("malformed exposition label block: trailing comma in {label_body:?}");
            }
        }
        let key_start = i;
        if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            panic!("malformed exposition label block: invalid label key in {label_body:?}");
        }
        i += 1;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let key = &label_body[key_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            panic!("malformed exposition label block: missing '=' in {label_body:?}");
        }
        if !keys.insert(key.to_string()) {
            panic!("malformed exposition label block: duplicate label key {key} in {label_body:?}");
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'"' {
            panic!(
                "malformed exposition label block: expected quoted value for key {key} in \
                 {label_body:?}"
            );
        }
        i += 1;
        let mut closed = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\\' {
                if i + 1 >= bytes.len() {
                    panic!("malformed exposition label block: trailing escape in {label_body:?}");
                }
                if !matches!(bytes[i + 1], b'\\' | b'"' | b'n') {
                    panic!(
                        "malformed exposition label block: invalid escape in value for key {key} \
                         in {label_body:?}"
                    );
                }
                i += 2;
                continue;
            }
            if b == b'"' {
                i += 1;
                closed = true;
                break;
            }
            i += 1;
        }
        if !closed {
            panic!(
                "malformed exposition label block: unclosed value for key {key} in {label_body:?}"
            );
        }
        first = false;
    }
    keys
}

fn parse_exposition_families(text: &str) -> BTreeMap<String, ExpositionFamily> {
    let mut helps: BTreeMap<String, String> = BTreeMap::new();
    let mut types: BTreeMap<String, String> = BTreeMap::new();
    let mut labels: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let Some((name, help)) = rest.split_once(' ') else {
                continue;
            };
            if let Some(previous) = helps.insert(name.to_string(), help.to_string()) {
                assert_eq!(previous, help, "conflicting HELP declarations for {name}");
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut parts = rest.split_whitespace();
            let name = parts.next().unwrap_or_default();
            let ty = parts.next().unwrap_or_default();
            if !name.is_empty() {
                if let Some(previous) = types.insert(name.to_string(), ty.to_string()) {
                    assert_eq!(previous, ty, "conflicting TYPE declarations for {name}");
                }
                labels.entry(name.to_string()).or_default();
            }
            continue;
        }
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let Some(prefix) = split_sample_prefix(line) else {
            continue;
        };
        let (name, label_body) = if let Some(open) = prefix.find('{') {
            let close = prefix
                .rfind('}')
                .expect("sample prefix opened label block without closing brace");
            if close <= open {
                panic!("malformed exposition sample line: invalid label block in {line}");
            }
            (&prefix[..open], Some(&prefix[open + 1..close]))
        } else {
            (prefix, None)
        };
        let Some(family) = family_for_sample_name(name, &types) else {
            continue;
        };
        let entry = labels.entry(family).or_default();
        if let Some(body) = label_body {
            entry.extend(parse_label_keys(body));
        }
    }

    let mut out = BTreeMap::new();
    for (name, ty) in types {
        out.insert(
            name.clone(),
            ExpositionFamily {
                help: helps.remove(&name).unwrap_or_default(),
                metric_type: ty,
                labels: labels.remove(&name).unwrap_or_default(),
            },
        );
    }
    out
}

fn ferrum_metric_names_in_text(
    text: &str,
    contract: &BTreeMap<String, FamilyContract>,
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let token = &text[start..i];
            // Ferrum-owned prefixes plus the literal external names we
            // deliberately admit, so the allowlist is actually exercised
            // rather than being unreachable behind a Ferrum-only prefix test.
            if token.starts_with("ferrum_")
                || token.starts_with("chargeback_sink_")
                || BUNDLED_EXTERNAL_METRIC_ALLOWLIST.contains(&token)
            {
                names.insert(normalize_family_name(token, contract));
            }
            continue;
        }
        i += 1;
    }
    names
}

/// Extract `# TYPE` families from Rust string-literal contents only.
fn type_literals_in_rust_source(text: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for literal in extract_rust_string_literal_contents(text) {
        let mut search_from = 0;
        while let Some(rel) = literal[search_from..].find("# TYPE ") {
            let start = search_from + rel;
            let rest = &literal[start + "# TYPE ".len()..];
            let mut parts = rest.split_whitespace();
            let Some(name) = parts.next() else {
                search_from = start + 1;
                continue;
            };
            let Some(ty) = parts.next() else {
                search_from = start + 1;
                continue;
            };
            if (name.starts_with("ferrum_") || name.starts_with("chargeback_sink_"))
                && matches!(ty, "counter" | "gauge" | "histogram" | "summary")
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                found
                    .entry(name.to_string())
                    .or_default()
                    .insert(ty.to_string());
            }
            search_from = start + 1;
        }
    }
    found
}

fn extract_rust_string_literal_contents(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                continue;
            }
        }
        if bytes[i] == b'\'' {
            // Rust char literal. `'"'` would otherwise open a phantom string,
            // invert "code" and "string" for the rest of the file, and silently
            // drop every later `# TYPE` literal — turning this fail-closed
            // inventory gate into a silent pass. Lifetimes (`'a`, `'static`,
            // `'_`) match neither branch and fall through to a plain advance.
            if i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                let from = (i + 3).min(bytes.len());
                if let Some(rel) = bytes[from..].iter().position(|&b| b == b'\'') {
                    i = from + rel + 1;
                    continue;
                }
            } else if i + 2 < bytes.len() && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'r' && i + 1 < bytes.len() && (bytes[i + 1] == b'#' || bytes[i + 1] == b'"')
        {
            let mut j = i + 1;
            let mut hashes = 0;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                j += 1;
                let end_pat = format!("\"{}", "#".repeat(hashes));
                if let Some(rel) = text[j..].find(&end_pat) {
                    out.push(text[j..j + rel].to_string());
                    i = j + rel + end_pat.len();
                    continue;
                }
                break;
            }
        }
        if bytes[i] == b'"' {
            let mut j = i + 1;
            let mut buf = String::new();
            while j < bytes.len() {
                let c = bytes[j];
                if c == b'\\' {
                    if j + 1 >= bytes.len() {
                        break;
                    }
                    let esc = bytes[j + 1];
                    if esc == b'\n' {
                        j += 2;
                        continue;
                    }
                    match esc {
                        b'n' => buf.push('\n'),
                        b't' => buf.push('\t'),
                        b'r' => buf.push('\r'),
                        b'"' | b'\\' => buf.push(esc as char),
                        _ => buf.push(esc as char),
                    }
                    j += 2;
                    continue;
                }
                if c == b'"' {
                    out.push(buf);
                    j += 1;
                    break;
                }
                buf.push(c as char);
                j += 1;
            }
            i = j;
            continue;
        }
        i += 1;
    }
    out
}

fn walk_production_rust_sources() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![src];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

fn scan_production_type_literals() -> BTreeMap<String, BTreeSet<String>> {
    let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for path in walk_production_rust_sources() {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for (name, types) in type_literals_in_rust_source(&text) {
            found.entry(name).or_default().extend(types);
        }
    }
    found
}

fn make_summary(proxy_id: &str) -> TransactionSummary {
    TransactionSummary {
        // Terminal-log trigger carrier: stamped centrally by
        // `log_with_mirror` from the authoritative RequestContext.
        plugin_trigger_decisions: Default::default(),
        namespace: "ferrum".to_string(),
        timestamp_received: "2025-01-01T00:00:00Z".to_string(),
        client_ip: "127.0.0.1".to_string(),
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        http_method: "GET".to_string(),
        request_path: "/contract".to_string(),
        proxy_id: Some(proxy_id.to_string()),
        proxy_name: Some("Contract".to_string()),
        backend_target: Some("http://localhost:3000".to_string()),
        backend_resolved_ip: None,
        response_status_code: 200,
        latency_total_ms: 12.0,
        latency_gateway_processing_ms: 2.0,
        latency_backend_ttfb_ms: 8.0,
        latency_backend_total_ms: 9.0,
        latency_plugin_execution_ms: 1.0,
        latency_plugin_external_io_ms: 0.0,
        latency_gateway_overhead_ms: 1.0,
        request_user_agent: Some("contract".to_string()),
        response_streamed: false,
        client_disconnected: false,
        error_class: None,
        body_error_class: None,
        body_completed: true,
        response_delivery: Default::default(),
        bytes_sent: 32,
        bytes_received: 64,
        grpc_request_messages: 0,
        grpc_response_messages: 0,
        mirror: false,
        metadata: ferrum_edge::plugins::MetadataMap::default(),
        ai_usage_export: None,
        proxy_lifecycle_generation: None,
    }
}

fn make_stream_summary(proxy_id: &str, protocol: &str) -> StreamTransactionSummary {
    StreamTransactionSummary {
        plugin_trigger_decisions: Default::default(),
        namespace: "ferrum".to_string(),
        proxy_id: proxy_id.to_string(),
        proxy_lifecycle_generation: None,
        proxy_name: Some("Stream".to_string()),
        client_ip: "127.0.0.1".to_string(),
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        backend_target: "127.0.0.1:9000".to_string(),
        backend_resolved_ip: None,
        protocol: protocol.to_string(),
        listen_port: 8080,
        duration_ms: 15.0,
        bytes_sent: 128,
        bytes_received: 256,
        connection_error: None,
        error_class: None,
        disconnect_direction: None,
        disconnect_cause: None,
        timestamp_connected: "2025-01-01T00:00:00Z".to_string(),
        timestamp_disconnected: "2025-01-01T00:00:01Z".to_string(),
        sni_hostname: None,
        metadata: ferrum_edge::plugins::MetadataMap::default(),
    }
}

/// Build a representative authenticated `/metrics` body from public emitters.
///
/// Seeds registry-backed families (including the DOC-10 cited database-delta,
/// remote-discovery, and raw-TCP egress signals), appends process observability
/// and notification-delivery families, appends default-prefix mesh BPF families,
/// and appends api_chargeback registry families. Kafka / log-sink / chargeback
/// sink series require live plugin/process state and are covered by the
/// inventory + chart validators rather than this scrape fixture.
fn representative_exposition() -> String {
    let registry = MetricsRegistry::new();
    registry.configure(60, 3600, 0, 10_000, "contract-ns");
    registry.record(&make_summary("contract-proxy"));
    for decision in ferrum_edge::plugins::prometheus_metrics::AdaptiveConcurrencyDecision::ALL {
        registry.record_adaptive_concurrency_decision("contract-proxy", decision);
    }
    let mut grpc_summary = make_summary("contract-grpc-proxy");
    grpc_summary
        .metadata
        .insert("grpc_status".to_string(), "0".to_string());
    registry.record(&grpc_summary);

    let mut failed = make_summary("contract-5xx-proxy");
    failed.response_status_code = 503;
    failed
        .metadata
        .insert("rejection_phase".to_string(), "overload".to_string());
    registry.record(&failed);

    let mut mesh_http = make_summary("mesh-http");
    mesh_http.metadata.extend([
        ("mesh.source.workload".into(), "frontend".into()),
        ("mesh.source.namespace".into(), "default".into()),
        (
            "mesh.source.principal".into(),
            "spiffe://cluster.local/ns/default/sa/frontend".into(),
        ),
        ("mesh.source.app".into(), "frontend".into()),
        ("mesh.source.service".into(), "frontend".into()),
        ("mesh.destination.workload".into(), "orders".into()),
        ("mesh.destination.namespace".into(), "default".into()),
        (
            "mesh.destination.principal".into(),
            "spiffe://cluster.local/ns/default/sa/orders".into(),
        ),
        ("mesh.destination.app".into(), "orders".into()),
        ("mesh.destination.service".into(), "orders".into()),
        ("mesh.request_protocol".into(), "http".into()),
        ("mesh.response_flags".into(), "-".into()),
        (
            "mesh.connection_security_policy".into(),
            "mutual_tls".into(),
        ),
    ]);
    mesh_http.bytes_sent = 128;
    mesh_http.bytes_received = 256;
    registry.record(&mesh_http);

    let mut mesh_grpc = mesh_http.clone();
    mesh_grpc.proxy_id = Some("mesh-grpc".into());
    mesh_grpc
        .metadata
        .insert("mesh.request_protocol".into(), "grpc".into());
    mesh_grpc.grpc_request_messages = 2;
    mesh_grpc.grpc_response_messages = 3;
    registry.record(&mesh_grpc);

    let mut tcp_meta = HashMap::new();
    tcp_meta.extend([
        (
            ferrum_edge::plugins::mesh::prometheus_helpers::MESH_PROMETHEUS_METRICS_OBSERVED_METADATA
                .into(),
            "1".into(),
        ),
        (
            ferrum_edge::plugins::mesh::prometheus_helpers::MESH_WORKLOAD_METRICS_OBSERVED_METADATA
                .into(),
            "1".into(),
        ),
        ("mesh.source.workload".into(), "frontend".into()),
        ("mesh.source.namespace".into(), "default".into()),
        (
            "mesh.source.principal".into(),
            "spiffe://cluster.local/ns/default/sa/frontend".into(),
        ),
        ("mesh.source.app".into(), "frontend".into()),
        ("mesh.source.service".into(), "frontend".into()),
        ("mesh.destination.workload".into(), "db".into()),
        ("mesh.destination.namespace".into(), "default".into()),
        (
            "mesh.destination.principal".into(),
            "spiffe://cluster.local/ns/default/sa/db".into(),
        ),
        ("mesh.destination.app".into(), "db".into()),
        ("mesh.destination.service".into(), "db".into()),
        ("mesh.request_protocol".into(), "tcp".into()),
        ("mesh.response_flags".into(), "-".into()),
        (
            "mesh.connection_security_policy".into(),
            "mutual_tls".into(),
        ),
    ]);
    registry.finalize_mesh_tcp_opened(&mut tcp_meta, "mesh-tcp", Some("db"));
    let mut tcp_summary = make_stream_summary("mesh-tcp", "tcp");
    tcp_summary.metadata = tcp_meta.into_iter().collect();
    tcp_summary.bytes_sent = 1024;
    tcp_summary.bytes_received = 2048;
    registry.record_stream(&tcp_summary);

    // Pre-routing rejections never reach a plugin; seeding one route miss pins
    // the family's HELP/TYPE/label keys.
    registry.record_unmatched_request(ferrum_edge::diagnostic_ref::ROUTE_NOT_FOUND_PHASE, 404);
    registry.record_rate_limit_exceeded();
    registry.record_tcp_connection_throttle_rejection("contract-tcp-proxy");
    registry.record_rate_limit_local_fallback_decision();
    registry.record_rate_limit_enforcement_unavailable();
    registry.record_request_mirror_dispatched();
    registry.record_mesh_tcp_egress_connection("hbone", true);
    registry.record_mesh_tcp_egress_connection("mtls", false);
    // Inner-application-connection reuse inside fenced HBONE tunnels (issue
    // #5042 step 2). Both labels are compiled-in, so exercising one protocol
    // and one event pins the family's HELP/TYPE/label keys.
    registry.record_hbone_inner_pool_event(
        ferrum_edge::plugins::prometheus_metrics::HboneInnerPoolProtocol::Http1,
        ferrum_edge::plugins::prometheus_metrics::HboneInnerPoolEvent::Hit,
    );
    registry.record_hbone_inner_pool_event(
        ferrum_edge::plugins::prometheus_metrics::HboneInnerPoolProtocol::H2,
        ferrum_edge::plugins::prometheus_metrics::HboneInnerPoolEvent::Miss,
    );
    // A check-in a retirement refused carries its OWN `event` value, so an
    // operator can tell "the destination stopped advertising the fence" apart
    // from "a trust drain cut live leases".
    registry.record_hbone_inner_pool_event(
        ferrum_edge::plugins::prometheus_metrics::HboneInnerPoolProtocol::Http1,
        ferrum_edge::plugins::prometheus_metrics::HboneInnerPoolEvent::Fenced,
    );
    let mut stream_err = make_stream_summary("stream-proxy", "tcp");
    stream_err.error_class = Some(ferrum_edge::retry::ErrorClass::DnsLookupError);
    registry.record_stream(&stream_err);

    let delta = Arc::new(DatabaseDeltaPollMetrics::default());
    delta.record_poll_completed();
    registry.set_database_delta_poll_metrics(delta);

    let k8s_metrics = Arc::new(ControllerMetrics::new());
    registry.set_k8s_controller_metrics(k8s_metrics);

    let suffix = format!("{}-{}", std::process::id(), line!());
    let cluster = format!("remote-{suffix}");
    let trust_domain = format!("td-{suffix}.example");
    prometheus_helpers::increment_mesh_remote_discovery_poll_failure(&cluster, &trust_domain);
    prometheus_helpers::record_mesh_remote_discovery_poll_success(
        &cluster,
        &trust_domain,
        1_700_000_000,
    );
    prometheus_helpers::record_mesh_cert_expiry_seconds(
        format!("spiffe://example/ns/{suffix}/sa/gw"),
        "spire_agent",
        3600,
    );
    // Closed-set protocol/outcome only — never an endpoint URL, node id, or
    // credential path. Seeds the issue-#3854 family so representative
    // exposition matches the inventory even when no sibling test has counted.
    prometheus_helpers::increment_mesh_config_stream_attempt("stock_xds", "remote_clean_eof");
    // Emitted once a mesh data plane has accepted a generation, at zero for
    // every reason when it opened all its stream listeners.
    ferrum_edge::modes::mesh::stream_listener_scope::RefusalCounts::of(
        &ferrum_edge::config::types::GatewayConfig::default(),
    )
    .publish();

    let mut output = registry.render_uncached();
    let config_stream = MeshStreamTracker::new(
        "native",
        MeshConfigStreamCredential::NotConfigured,
        MeshStreamTimings::default(),
    );
    prometheus_helpers::render_mesh_config_stream_connected(
        &mut output,
        Some(config_stream.status(true)),
        &registry.gateway_namespace_label_fragment(),
    );
    output.push_str(&ferrum_edge::plugins::utils::jwks_cache::render_prometheus());
    output.push_str(&ferrum_edge::observability_delivery::render_prometheus());
    output.push_str(&ferrum_edge::plugins::utils::sink_loss::render_prometheus());
    output.push_str(&ferrum_edge::notifications::render_delivery_prometheus());

    let bpf =
        MeshBpfMetrics::new(&serde_json::json!({})).expect("default bpf metrics plugin config");
    output.push_str(&bpf.exporter().render_prometheus());

    let chargeback = ChargebackRegistry::new();
    chargeback.configure(60, 3600, 0, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_RETAINED_BYTES);
    let scope = InstanceScope::new("USD", "contract-ns");
    chargeback.record_http(
        &scope,
        "contract-consumer",
        "contract-proxy",
        "Contract API",
        200,
        0.00001,
        64,
        32,
        0.0001,
        0.0002,
    );
    chargeback.record_stream(
        &scope,
        "contract-consumer",
        "stream-proxy",
        "Contract Stream",
        0.0005,
        128,
        256,
        0.0003,
        0.0004,
    );
    output.push_str(
        &chargeback
            .render_prometheus_uncached()
            .expect("chargeback prometheus render"),
    );
    // Data-path families (issue #4156). Rendered through the same public
    // sub-renderers the `/metrics` handler uses, seeded with one upstream, one
    // active ejection, one passive ejection, and one breaker so every label key
    // the inventory declares is actually exercised by a sample line.
    let data_ns_label = ",namespace=\"contract-ns\"";
    let mut data_path = String::new();
    ferrum_edge::data_path_metrics::render_process_families(&mut data_path, data_ns_label);

    let overload = ferrum_edge::overload::OverloadState::new();
    overload
        .disable_keepalive
        .store(true, std::sync::atomic::Ordering::Relaxed);
    overload
        .port_exhaustion_events
        .store(3, std::sync::atomic::Ordering::Relaxed);
    ferrum_edge::data_path_metrics::render_overload(&mut data_path, &overload, data_ns_label);

    let upstream_json = serde_json::json!({
        "id": "contract-upstream",
        "namespace": "contract-ns",
        "targets": [
            {"host": "backend-a.internal", "port": 8080},
            {"host": "backend-b.internal", "port": 8080}
        ]
    });
    let mut data_config = ferrum_edge::config::types::GatewayConfig::default();
    data_config
        .upstreams
        .push(serde_json::from_value(upstream_json).expect("contract fixture upstream"));

    let health = ferrum_edge::health_check::HealthChecker::new();
    let active_key = "contract-ns|contract-upstream::backend-b.internal:8080".to_string();
    health.active_unhealthy_targets.insert(active_key, 1);
    let passive_json = serde_json::json!({"unhealthy_threshold": 1});
    let passive: ferrum_edge::config::types::PassiveHealthCheck =
        serde_json::from_value(passive_json).expect("contract fixture passive policy");
    let target_json = serde_json::json!({"host": "backend-a.internal", "port": 8080});
    let passive_target: ferrum_edge::config::types::UpstreamTarget =
        serde_json::from_value(target_json).expect("contract fixture target");
    health.report_response(
        "contract-ns",
        "contract-proxy",
        "contract-upstream",
        &passive_target,
        503,
        false,
        Some(&passive),
    );
    let data_load_balancer = ferrum_edge::load_balancer::LoadBalancerCache::new(&data_config);
    ferrum_edge::data_path_metrics::render_upstream_health(
        &mut data_path,
        &data_load_balancer.load(),
        &health,
        data_ns_label,
    );

    let breakers = ferrum_edge::circuit_breaker::CircuitBreakerCache::with_max_entries(64);
    breakers.get_or_create(
        "contract-ns",
        "contract-proxy",
        Some("backend-a.internal:8080"),
        &ferrum_edge::config::types::CircuitBreakerConfig::default(),
    );
    ferrum_edge::data_path_metrics::render_circuit_breakers(
        &mut data_path,
        &breakers,
        data_ns_label,
    );

    ferrum_edge::data_path_metrics::render_connection_pools(
        &mut data_path,
        &[
            ("http", 2),
            ("grpc", 1),
            ("http2", 1),
            ("http3", 0),
            ("hbone", 0),
            ("mesh_mtls", 0),
            ("mesh_mtls_tunnel", 1),
        ],
        32,
        data_ns_label,
    );
    ferrum_edge::data_path_metrics::render_mesh_mtls_tunnel_pool(
        &mut data_path,
        &ferrum_edge::proxy::mesh_mtls_pool::MeshMtlsTunnelPoolStats {
            connections: 1,
            active_streams: 3,
            connections_opened: 2,
            streams_reused: 5,
            streams_new_connection: 2,
            saturation_waits_admitted: 1,
            saturation_waits_timed_out: 0,
        },
        data_ns_label,
    );
    output.push_str(&data_path);
    output
}

#[test]
fn prometheus_metric_contract_is_sorted_unique_and_well_formed() {
    let contract = load_contract();
    assert!(!contract.is_empty(), "contract must not be empty");
    // Assert over the array order in the file. `load_contract` returns a
    // BTreeMap, so asserting over its keys would be sorted by construction and
    // could never fail. Uniqueness is already enforced there on insert.
    let contract_value: Value =
        serde_json::from_str(PROMETHEUS_METRIC_CONTRACT_JSON).expect("contract JSON parses");
    let file_order: Vec<&str> = contract_value
        .as_array()
        .expect("contract JSON is an array")
        .iter()
        .map(|item| item["name"].as_str().expect("name"))
        .collect();
    assert!(
        file_order.windows(2).all(|w| w[0] < w[1]),
        "docs/prometheus_metric_contract.json family names must be strictly sorted"
    );
    for fam in contract.values() {
        assert!(
            matches!(
                fam.metric_type.as_str(),
                "counter" | "gauge" | "histogram" | "summary"
            ),
            "{} has invalid type {}",
            fam.name,
            fam.metric_type
        );
        assert!(!fam.help.is_empty(), "{} missing help", fam.name);
        assert!(
            !fam.help.ends_with("\\n"),
            "{} HELP includes the exposition line terminator",
            fam.name
        );
        assert!(
            matches!(
                fam.bundled.as_str(),
                "alert" | "dashboard" | "alert_and_dashboard" | "documented_only"
            ),
            "{} has invalid bundled {}",
            fam.name,
            fam.bundled
        );
        assert!(
            matches!(
                fam.emission.as_str(),
                "always"
                    | "conditional"
                    | "when_series_present"
                    | "when_plugin_enabled"
                    | "when_process_initialized"
            ),
            "{} has invalid emission {}",
            fam.name,
            fam.emission
        );
    }
    for required in [
        "ferrum_database_delta_consecutive_identical_rejections",
        "ferrum_mesh_tcp_egress_connections_total",
        "ferrum_mesh_remote_discovery_poll_failures_total",
        "ferrum_mesh_remote_discovery_poll_successes_total",
        "ferrum_mesh_remote_discovery_last_success_timestamp_seconds",
        "ferrum_mesh_remote_discovery_endpoint_age_seconds",
    ] {
        assert!(
            contract.contains_key(required),
            "DOC-10 required family missing from contract: {required}"
        );
    }
    // Retired families must not be re-listed. `ferrum_xds_warming_partial_
    // applies_total` was removed in #7027: the xDS DP only builds coherent
    // slices, so a skewed apply (the only thing it counted) cannot happen.
    assert!(
        !contract.contains_key("ferrum_xds_warming_partial_applies_total"),
        "retired family must not be in the contract: ferrum_xds_warming_partial_applies_total"
    );
    for required in API_CHARGEBACK_FAMILIES {
        let fam = contract
            .get(*required)
            .unwrap_or_else(|| panic!("api_chargeback family missing from contract: {required}"));
        assert_eq!(fam.emission, "when_plugin_enabled");
        assert_eq!(fam.subsystem, "api_chargeback");
        assert_eq!(fam.bundled, "documented_only");
    }
    let calls = &contract["ferrum_api_chargeable_calls_total"];
    assert_eq!(calls.metric_type, "counter");
    assert_eq!(
        calls.labels,
        BTreeSet::from([
            "consumer".into(),
            "proxy_id".into(),
            "proxy_name".into(),
            "status_code".into(),
            "currency".into(),
            "namespace".into(),
        ])
    );
    let bandwidth = &contract["ferrum_api_bandwidth_charges_total"];
    assert_eq!(bandwidth.metric_type, "counter");
    assert!(bandwidth.labels.contains("direction"));
    assert!(bandwidth.labels.contains("protocol_family"));
    let entries = &contract["ferrum_api_chargeback_registry_entries"];
    assert_eq!(entries.metric_type, "gauge");
    assert!(entries.labels.is_empty());
    let asserted_identity = &contract["ferrum_mesh_node_waypoint_asserted_identity_total"];
    assert_eq!(
        asserted_identity.labels,
        BTreeSet::from(["gateway_namespace".into(), "reason".into(), "result".into(),])
    );
}

#[test]
fn prometheus_metrics_reference_documents_every_contract_family() {
    let contract = load_contract();
    let doc = PROMETHEUS_METRICS_REFERENCE_MD;
    assert!(
        doc.contains("# Prometheus Metrics Contract (DOC-10)"),
        "operator reference missing DOC-10 title"
    );
    let inventory_section = doc
        .split_once("## Complete family inventory")
        .and_then(|(_, rest)| rest.split_once("## Bundled observability surfaces"))
        .map(|(inventory, _)| inventory)
        .expect("operator reference has a bounded complete-inventory section");
    let actual_rows = inventory_section
        .lines()
        .filter(|line| line.starts_with("| `"))
        .collect::<Vec<_>>();
    let expected_rows = contract
        .values()
        .map(|fam| {
            let labels = if fam.label_order.is_empty() {
                "—".to_string()
            } else {
                fam.label_order
                    .iter()
                    .map(|label| format!("`{label}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            format!(
                "| `{}` | {} | {} | `{}` | `{}` | `{}` | {} |",
                fam.name,
                fam.metric_type,
                labels,
                fam.subsystem,
                fam.bundled,
                fam.emission,
                fam.help
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        actual_rows, expected_rows,
        "docs/prometheus_metrics.md complete inventory must be generated exactly from the contract"
    );
    for section in [
        "Database rejected-delta polling",
        "Mesh remote-cluster endpoint discovery",
        "Raw-TCP mesh egress",
        "Endpoint-age runbook",
        "Poll-failure runbook",
        "Istio status CAS",
    ] {
        assert!(
            doc.contains(section),
            "operator reference missing runbook section: {section}"
        );
    }
}

#[test]
fn representative_metrics_exposition_matches_contract() {
    let contract = load_contract();
    let exposition = representative_exposition();
    let emitted = parse_exposition_families(&exposition);

    assert!(
        !emitted.is_empty(),
        "representative exposition produced no metric families"
    );

    let mut undocumented = Vec::new();
    for (name, observed) in &emitted {
        let Some(fam) = contract.get(name) else {
            undocumented.push(name.clone());
            continue;
        };
        assert_eq!(
            fam.metric_type, observed.metric_type,
            "type drift for {name}: contract={} exposition={}",
            fam.metric_type, observed.metric_type
        );
        assert_eq!(fam.help, observed.help, "HELP drift for family {name}");
        assert_eq!(
            fam.labels, observed.labels,
            "label-key drift for family {name}"
        );
    }
    assert!(
        undocumented.is_empty(),
        "undocumented metric families in representative /metrics exposition: {undocumented:?}"
    );

    for fam in contract.values().filter(|f| f.emission == "always") {
        // Log-sink families are inventoried as when_process_initialized; the
        // remaining `always` set must appear in this fixture.
        assert!(
            emitted.contains_key(&fam.name),
            "always-emitted family missing from representative exposition: {}",
            fam.name
        );
    }

    for required in [
        "ferrum_database_delta_consecutive_identical_rejections",
        "ferrum_request_body_bytes_total",
        "ferrum_response_body_bytes_total",
        "ferrum_unmatched_requests_total",
        "ferrum_tcp_connection_throttle_rejections_total",
        "ferrum_mesh_tcp_egress_connections_total",
        "ferrum_mesh_mtls_tunnel_pool_active_streams",
        "ferrum_mesh_mtls_tunnel_pool_connections_opened_total",
        "ferrum_mesh_mtls_tunnel_pool_streams_total",
        "ferrum_mesh_mtls_tunnel_pool_saturation_waits_total",
        "ferrum_mesh_hbone_inner_pool_events_total",
        "ferrum_mesh_remote_discovery_poll_failures_total",
        "ferrum_mesh_remote_discovery_poll_successes_total",
        "ferrum_mesh_remote_discovery_last_success_timestamp_seconds",
        "ferrum_mesh_remote_discovery_endpoint_age_seconds",
        "ferrum_mesh_stream_listeners_unopened",
        "ferrum_mesh_config_stream_connected",
        "ferrum_mesh_bpf_tcp_events_total",
        "ferrum_api_chargeable_calls_total",
        "ferrum_api_charges_total",
        "ferrum_api_bandwidth_charges_total",
        "ferrum_api_chargeback_registry_entries",
        "ferrum_database_delta_backoff_bucket",
        "ferrum_k8s_controller_istio_status_conflicts_total",
        "ferrum_k8s_controller_istio_status_missing_uid_total",
        "ferrum_k8s_controller_istio_status_retries_total",
        "ferrum_k8s_controller_reconciliations_total",
        "ferrum_k8s_controller_translations_abandoned_total",
        "ferrum_k8s_controller_watch_idle_relists_total",
        "ferrum_k8s_controller_watch_evidence_refresh_relists_total",
        "ferrum_k8s_controller_watch_deletes_total",
        "ferrum_k8s_controller_watch_errors_total",
        "ferrum_k8s_controller_watch_relist_missed_deletes_total",
        "ferrum_k8s_controller_watch_relist_missed_adds_total",
        "ferrum_k8s_controller_config_publications_total",
        "ferrum_k8s_controller_route_status_publications_total",
    ] {
        assert!(
            emitted.contains_key(required),
            "representative exposition missing required family {required}"
        );
    }
    let backoff = &emitted["ferrum_database_delta_backoff_bucket"];
    assert_eq!(backoff.metric_type, "gauge");
    assert!(
        backoff.labels.contains("bucket"),
        "backoff bucket gauge labels must include the bucket key: {:?}",
        backoff.labels
    );
}

#[test]
fn bundled_prometheus_rule_metric_refs_are_inventoried_or_allowlisted() {
    let contract = load_contract();
    let allow: BTreeSet<&str> = BUNDLED_EXTERNAL_METRIC_ALLOWLIST.iter().copied().collect();
    let mut names = ferrum_metric_names_in_text(BUNDLED_PROMETHEUS_RULE_TEMPLATE, &contract);
    names.extend(ferrum_metric_names_in_text(
        BUNDLED_GATEWAY_PROMETHEUS_RULE_TEMPLATE,
        &contract,
    ));
    let mut unknown = Vec::new();
    for name in &names {
        if allow.contains(name.as_str()) {
            continue;
        }
        if !contract.contains_key(name) {
            unknown.push(name.clone());
        }
    }
    assert!(
        unknown.is_empty(),
        "PrometheusRule references unknown Ferrum families: {unknown:?}"
    );

    // The allowlist records deliberate non-Ferrum references. Keep it honest:
    // a stale entry (its alert deleted) or an entry that is really a Ferrum
    // family must not sit here unnoticed.
    for external in BUNDLED_EXTERNAL_METRIC_ALLOWLIST {
        assert!(
            names.contains(*external),
            "stale external metric allowlist entry: {external} is no longer \
             referenced by the bundled PrometheusRule"
        );
        assert!(
            !contract.contains_key(*external),
            "external allowlist shadows an inventoried family: {external}"
        );
    }
}

#[test]
fn bundled_grafana_dashboard_metric_refs_are_inventoried() {
    let contract = load_contract();
    const DASHBOARDS: &[&str] = &[
        include_str!("../../../charts/ferrum-mesh/dashboards/certificate-posture.json"),
        include_str!("../../../charts/ferrum-mesh/dashboards/egress-scope.json"),
        include_str!("../../../charts/ferrum-mesh/dashboards/gateway-overview.json"),
        include_str!("../../../charts/ferrum-mesh/dashboards/mesh-overview.json"),
        include_str!("../../../charts/ferrum-mesh/dashboards/policy-deny.json"),
        include_str!("../../../charts/ferrum-gateway/dashboards/gateway-overview.json"),
    ];
    let mut unknown = Vec::new();
    for dash in DASHBOARDS {
        for name in ferrum_metric_names_in_text(dash, &contract) {
            if BUNDLED_EXTERNAL_METRIC_ALLOWLIST.contains(&name.as_str()) {
                continue;
            }
            if !contract.contains_key(&name) {
                unknown.push(name);
            }
        }
    }
    unknown.sort();
    unknown.dedup();
    assert!(
        unknown.is_empty(),
        "Grafana dashboards reference unknown Ferrum families: {unknown:?}"
    );
}

/// One `percentunit` panel target in a bundled dashboard.
#[derive(Debug)]
struct RatioPanelTarget {
    dashboard: &'static str,
    panel: u64,
    panel_type: String,
    instant: bool,
    expr: String,
}

/// Every `percentunit` panel target in the bundled dashboards.
fn bundled_percentunit_panel_exprs() -> Vec<RatioPanelTarget> {
    const DASHBOARDS: &[(&str, &str)] = &[
        (
            "ferrum-mesh/certificate-posture.json",
            include_str!("../../../charts/ferrum-mesh/dashboards/certificate-posture.json"),
        ),
        (
            "ferrum-mesh/egress-scope.json",
            include_str!("../../../charts/ferrum-mesh/dashboards/egress-scope.json"),
        ),
        (
            "ferrum-mesh/gateway-overview.json",
            include_str!("../../../charts/ferrum-mesh/dashboards/gateway-overview.json"),
        ),
        (
            "ferrum-mesh/mesh-overview.json",
            include_str!("../../../charts/ferrum-mesh/dashboards/mesh-overview.json"),
        ),
        (
            "ferrum-mesh/policy-deny.json",
            include_str!("../../../charts/ferrum-mesh/dashboards/policy-deny.json"),
        ),
        (
            "ferrum-gateway/gateway-overview.json",
            include_str!("../../../charts/ferrum-gateway/dashboards/gateway-overview.json"),
        ),
    ];
    fn walk(name: &'static str, panels: &[Value], out: &mut Vec<RatioPanelTarget>) {
        for panel in panels {
            if let Some(nested) = panel.get("panels").and_then(Value::as_array) {
                walk(name, nested, out);
            }
            if panel
                .pointer("/fieldConfig/defaults/unit")
                .and_then(Value::as_str)
                != Some("percentunit")
            {
                continue;
            }
            let id = panel.get("id").and_then(Value::as_u64).unwrap_or_default();
            for target in panel
                .get("targets")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(expr) = target.get("expr").and_then(Value::as_str) {
                    out.push(RatioPanelTarget {
                        dashboard: name,
                        panel: id,
                        panel_type: panel
                            .get("type")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        instant: target.get("instant").and_then(Value::as_bool) == Some(true),
                        expr: expr.to_string(),
                    });
                }
            }
        }
    }
    let mut out = Vec::new();
    for (name, text) in DASHBOARDS {
        let dashboard: Value = serde_json::from_str(text).expect("bundled dashboard is JSON");
        let panels = dashboard
            .get("panels")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        walk(name, &panels, &mut out);
    }
    out
}

/// Issues #7623 / #7626: a ratio panel divides by the denominator filtered to
/// positive values. `clamp_min(denominator, 1)` replaced any rate below 1/s
/// with 1/s (6 requests/minute with 2 failures showed 3.33%, not 33.33%), and
/// `(total > 0) and (unhealthy / total)` keeps the LEFT operand, so the
/// unhealthy-target panel showed the target count (200%) instead of the ratio.
/// The fixed forms were checked with `promtool test rules` at 6, 60 and 120
/// requests/minute, with idle counters, and for 0/1/2 of 2 unhealthy targets.
/// A ratio stat panel queries instantly: an idle window yields no sample, and a
/// range query reduced with `lastNotNull` would keep showing the last ratio
/// from before the traffic stopped.
#[test]
fn bundled_dashboard_ratio_panels_divide_by_a_positive_filtered_denominator() {
    let exprs = bundled_percentunit_panel_exprs();
    assert!(
        exprs.len() >= 9,
        "expected the bundled ratio panels, found {exprs:?}"
    );
    for RatioPanelTarget {
        dashboard,
        panel,
        panel_type,
        instant,
        expr,
    } in &exprs
    {
        if panel_type == "stat" {
            assert!(
                *instant,
                "{dashboard} panel {panel}: a ratio stat panel must be an instant query: {expr}"
            );
        }
        assert!(
            !expr.contains("clamp_min("),
            "{dashboard} panel {panel}: a clamped denominator understates low-volume ratios: {expr}"
        );
        assert!(
            !expr.contains(") and ("),
            "{dashboard} panel {panel}: `and` returns its left operand, not the ratio: {expr}"
        );
        if expr.contains(" / ") {
            assert!(
                expr.trim_end().ends_with(" > 0)") || expr.trim_end().ends_with(" > 0))"),
                "{dashboard} panel {panel}: the divisor must be filtered to positive values: {expr}"
            );
        }
    }
    let unhealthy: Vec<_> = exprs
        .iter()
        .filter(|target| target.expr.contains("ferrum_upstream_unhealthy_targets"))
        .collect();
    assert!(
        !unhealthy.is_empty(),
        "the unhealthy-target ratio panel is bundled"
    );
    for RatioPanelTarget {
        dashboard,
        panel,
        expr,
        ..
    } in unhealthy
    {
        let numerator = expr.find("ferrum_upstream_unhealthy_targets");
        let divisor = expr.find("/ (ferrum_upstream_targets");
        assert!(
            matches!((numerator, divisor), (Some(n), Some(d)) if n < d),
            "{dashboard} panel {panel}: unhealthy targets must be divided by the positive total: {expr}"
        );
    }
}

#[test]
fn bundled_classification_matches_chart_references() {
    let contract = load_contract();
    let mut alert_refs = ferrum_metric_names_in_text(BUNDLED_PROMETHEUS_RULE_TEMPLATE, &contract);
    alert_refs.extend(ferrum_metric_names_in_text(
        BUNDLED_GATEWAY_PROMETHEUS_RULE_TEMPLATE,
        &contract,
    ));
    let mut dashboard_refs = BTreeSet::new();
    for dash in [
        include_str!("../../../charts/ferrum-mesh/dashboards/certificate-posture.json"),
        include_str!("../../../charts/ferrum-mesh/dashboards/egress-scope.json"),
        include_str!("../../../charts/ferrum-mesh/dashboards/gateway-overview.json"),
        include_str!("../../../charts/ferrum-mesh/dashboards/mesh-overview.json"),
        include_str!("../../../charts/ferrum-mesh/dashboards/policy-deny.json"),
        include_str!("../../../charts/ferrum-gateway/dashboards/gateway-overview.json"),
    ] {
        dashboard_refs.extend(ferrum_metric_names_in_text(dash, &contract));
    }
    // The classification is exact, not just "referenced or not": a family a
    // bundled alert consumes must not be inventoried as dashboard-only
    // (issue #6352), and vice versa.
    for fam in contract.values() {
        let expected = match (
            alert_refs.contains(&fam.name),
            dashboard_refs.contains(&fam.name),
        ) {
            (true, true) => "alert_and_dashboard",
            (true, false) => "alert",
            (false, true) => "dashboard",
            (false, false) => "documented_only",
        };
        assert_eq!(
            fam.bundled, expected,
            "{} is classified as {} but bundled chart references make it {}",
            fam.name, fam.bundled, expected
        );
    }
}

#[test]
fn sample_suffix_normalization_preserves_semantic_bucket_gauges() {
    let contract = load_contract();
    assert_eq!(
        normalize_family_name("ferrum_database_delta_backoff_bucket", &contract),
        "ferrum_database_delta_backoff_bucket"
    );
    assert_eq!(
        normalize_family_name("ferrum_request_duration_ms_bucket", &contract),
        "ferrum_request_duration_ms"
    );
    assert_eq!(
        normalize_family_name("ferrum_request_duration_ms_sum", &contract),
        "ferrum_request_duration_ms"
    );
    assert_eq!(
        normalize_family_name("ferrum_request_duration_ms_count", &contract),
        "ferrum_request_duration_ms"
    );

    let exposition = "\
# HELP ferrum_database_delta_backoff_bucket Current rejected-delta retry backoff bucket. Exactly one bucket is 1.\n\
# TYPE ferrum_database_delta_backoff_bucket gauge\n\
ferrum_database_delta_backoff_bucket{bucket=\"none\",namespace=\"ns\"} 1\n\
# HELP ferrum_request_duration_ms Backend response time in milliseconds.\n\
# TYPE ferrum_request_duration_ms histogram\n\
ferrum_request_duration_ms_bucket{le=\"10\",proxy_id=\"p\"} 1\n\
ferrum_request_duration_ms_sum{proxy_id=\"p\"} 1\n\
ferrum_request_duration_ms_count{proxy_id=\"p\"} 1\n\
";
    let parsed = parse_exposition_families(exposition);
    assert_eq!(
        parsed["ferrum_database_delta_backoff_bucket"].metric_type,
        "gauge"
    );
    assert!(
        parsed["ferrum_database_delta_backoff_bucket"]
            .labels
            .contains("bucket")
    );
    assert_eq!(
        parsed["ferrum_request_duration_ms"].metric_type,
        "histogram"
    );
    assert!(parsed["ferrum_request_duration_ms"].labels.contains("le"));
    assert!(!parsed.contains_key("ferrum_database_delta_backoff"));
}

#[test]
fn production_type_literals_are_inventoried_with_matching_types() {
    let contract = load_contract();
    let found = scan_production_type_literals();
    assert!(
        !found.is_empty(),
        "expected production Rust # TYPE string literals under src/"
    );

    let mut missing = Vec::new();
    let mut mismatched = Vec::new();
    for (name, types) in &found {
        let Some(fam) = contract.get(name) else {
            missing.push(name.clone());
            continue;
        };
        if types != &BTreeSet::from([fam.metric_type.clone()]) {
            mismatched.push(format!(
                "{name}: contract={} source={types:?}",
                fam.metric_type
            ));
        }
    }
    assert!(
        missing.is_empty(),
        "production # TYPE families missing from inventory: {missing:?}"
    );
    assert!(
        mismatched.is_empty(),
        "production # TYPE type mismatches: {mismatched:?}"
    );

    for name in API_CHARGEBACK_FAMILIES {
        assert!(
            found.contains_key(*name),
            "api_chargeback family missing production # TYPE literal: {name}"
        );
    }
    // The sink writes every family as a complete literal, which is what lets
    // this scan notice one that the inventory lacks. A name assembled at run
    // time is invisible to it.
    let inventoried_sink: BTreeSet<&str> = contract
        .keys()
        .map(String::as_str)
        .filter(|name| name.starts_with("chargeback_sink_"))
        .collect();
    let literal_sink: BTreeSet<&str> = found
        .keys()
        .map(String::as_str)
        .filter(|name| name.starts_with("chargeback_sink_"))
        .collect();
    assert_eq!(literal_sink, inventoried_sink);
    let sink = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/plugins/api_chargeback_sink.rs"),
    )
    .expect("read src/plugins/api_chargeback_sink.rs");
    assert!(
        !sink.contains("# TYPE chargeback_sink_{") && !sink.contains("# TYPE {"),
        "write chargeback sink # TYPE lines as complete literals"
    );
}

/// The sink's process totals outlive every sink, and reading the status is
/// enough to start them, so a `/metrics` scrape shows these families with no
/// sink configured.
#[test]
fn chargeback_sink_families_render_without_a_configured_sink() {
    let _ = ferrum_edge::plugins::api_chargeback_sink::render_status_json();
    let output = ferrum_edge::plugins::api_chargeback_sink::render_prometheus();
    let contract = load_contract();
    let process_wide: Vec<&FamilyContract> = contract
        .values()
        .filter(|fam| {
            fam.subsystem == "api_chargeback_sink" && fam.emission == "when_process_initialized"
        })
        .collect();
    for name in [
        "chargeback_sink_per_event_dropped_total",
        "chargeback_sink_per_event_pending",
        "chargeback_sink_per_event_persisted_total",
        "chargeback_sink_per_event_received_total",
    ] {
        assert!(process_wide.iter().any(|fam| fam.name == name), "{name}");
    }
    for fam in process_wide {
        assert!(
            output.contains(&format!("# TYPE {} {}\n", fam.name, fam.metric_type)),
            "{} must render without a configured sink",
            fam.name
        );
    }
}

#[test]
fn production_type_literal_scanner_has_mutation_and_noise_regressions() {
    let contract = load_contract();
    let synthetic =
        r##"output.push_str("# TYPE ferrum_contract_mutation_missing_total counter\n");"##;
    let detected = type_literals_in_rust_source(synthetic);
    assert!(
        detected.contains_key("ferrum_contract_mutation_missing_total"),
        "synthetic undocumented # TYPE literal was not detected"
    );
    assert!(
        !contract.contains_key("ferrum_contract_mutation_missing_total"),
        "mutation sentinel must not be present in the inventory"
    );

    let noise = r#"
        // # TYPE ferrum_comment_noise_total counter
        let ferrum_identifier_noise_total = 1;
        /* # TYPE ferrum_block_comment_noise_total gauge */
    "#;
    assert!(
        type_literals_in_rust_source(noise).is_empty(),
        "comment/identifier noise must not be treated as exported # TYPE literals"
    );

    // A Rust char literal holding a quote must not desynchronize the string
    // tracker and mask a later `# TYPE` literal in the same file.
    let char_literal_source = r##"
        fn scan(ch: char) { if ch == '"' { return; } }
        output.push_str("# TYPE ferrum_after_char_literal_total counter\n");
    "##;
    let detected_after_char_literal = type_literals_in_rust_source(char_literal_source);
    assert!(
        detected_after_char_literal.contains_key("ferrum_after_char_literal_total"),
        "a Rust char literal containing a quote masked a later # TYPE literal"
    );
    assert!(
        !contract.contains_key("ferrum_after_char_literal_total"),
        "char-literal sentinel must not be present in the inventory"
    );
}

#[test]
fn parse_exposition_families_handles_quoted_label_values() {
    let exposition = "\
# HELP ferrum_api_bandwidth_charges_total Chargeable bandwidth by direction.\n\
# TYPE ferrum_api_bandwidth_charges_total counter\n\
ferrum_api_bandwidth_charges_total{consumer=\"contract-consumer\",proxy_id=\"contract-proxy\",proxy_name=\"Contract API\",currency=\"USD\",namespace=\"contract-ns\",direction=\"ingress\",protocol_family=\"http\"} 0.0002\n\
# HELP ferrum_api_escape_fixture_total Parser regression for escaped label values.\n\
# TYPE ferrum_api_escape_fixture_total counter\n\
ferrum_api_escape_fixture_total{note=\"quote: \\\" and slash: \\\\\",proxy_id=\"p\"} 1\n\
";
    let parsed = parse_exposition_families(exposition);
    assert_eq!(
        parsed["ferrum_api_bandwidth_charges_total"].labels,
        BTreeSet::from([
            "consumer".into(),
            "currency".into(),
            "direction".into(),
            "namespace".into(),
            "protocol_family".into(),
            "proxy_id".into(),
            "proxy_name".into(),
        ])
    );
    assert_eq!(
        parsed["ferrum_api_escape_fixture_total"].labels,
        BTreeSet::from(["note".into(), "proxy_id".into()])
    );
}

#[test]
fn exposition_label_parser_rejects_ambiguous_or_truncated_samples() {
    for malformed in [
        r#"first="one"second="two""#,
        r#"first="one","#,
        r#"first="one",first="two""#,
        r#"first="bad\q""#,
    ] {
        assert!(
            std::panic::catch_unwind(|| parse_label_keys(malformed)).is_err(),
            "malformed label block was accepted: {malformed:?}"
        );
    }
    assert!(
        std::panic::catch_unwind(|| split_sample_prefix(r#"ferrum_fixture{key="value"} "#))
            .is_err(),
        "sample without a value was accepted"
    );
}

/// Issue #4528: a database outage must be visible on `/metrics`.
///
/// `ferrum_database_poll_last_completed_timestamp_seconds` advances on every
/// normally completed poll tick — *including a handled error* — because it
/// detects poll-task death (issue #2986). It therefore keeps advancing right
/// through an outage, which is exactly why the shipped
/// `FerrumGatewayDatabasePollStale` alert could not fire. This test pins the
/// replacement signal: while the freshness gauge keeps advancing, the
/// availability gauge goes to `0` and the bounded failure counter rises.
#[test]
fn database_outage_is_visible_on_metrics_while_poll_freshness_still_advances() {
    use ferrum_edge::modes::database::DatabasePollFailureReason;
    use std::sync::atomic::{AtomicBool, Ordering};

    let registry = MetricsRegistry::new();
    registry.configure(60, 3600, 0, 10_000, "outage-ns");

    // The poll loop and `AdminState` share one `db_available` flag; the
    // metrics struct holds the SAME Arc, so the gauge cannot drift from the
    // admin API's view.
    let db_available = Arc::new(AtomicBool::new(true));
    let delta = Arc::new(DatabaseDeltaPollMetrics::with_config_source_flag(
        db_available.clone(),
    ));
    registry.set_database_delta_poll_metrics(delta.clone());

    // A healthy tick.
    delta.record_poll_completed();
    let healthy_poll_ms = delta.last_poll_completed_at_unix_ms();
    assert!(healthy_poll_ms > 0, "first poll tick must set freshness");
    let healthy = registry.render_uncached();
    assert!(
        healthy.contains("ferrum_database_config_source_connected{namespace=\"outage-ns\"} 1"),
        "a healthy config source must report 1:\n{healthy}"
    );

    // The store goes away. Every failure path routes through the one helper
    // that flips the shared flag and counts the failure together.
    delta.record_config_source_unavailable(DatabasePollFailureReason::Connectivity);
    delta.record_poll_completed();
    delta.record_config_source_unavailable(DatabasePollFailureReason::Connectivity);
    delta.record_poll_completed();

    assert!(
        !db_available.load(Ordering::Relaxed),
        "the shared admin-facing flag must observe the outage"
    );
    assert!(
        delta.last_poll_completed_at_unix_ms() >= healthy_poll_ms,
        "poll freshness must keep advancing during an outage — that is the \
         defect this metric pair exists to cover"
    );

    let outage = registry.render_uncached();
    assert!(
        outage.contains("ferrum_database_config_source_connected{namespace=\"outage-ns\"} 0"),
        "an unavailable config source must report 0:\n{outage}"
    );
    assert!(
        outage.contains(
            "ferrum_database_poll_failures_total{reason=\"connectivity\",namespace=\"outage-ns\"} 2"
        ),
        "connectivity failures must be counted:\n{outage}"
    );
    // The label set is closed and always fully rendered, so a reason that has
    // not fired is a stable zero rather than a missing series.
    for reason in ["validation_rejected", "migration_gate"] {
        assert!(
            outage.contains(&format!(
                "ferrum_database_poll_failures_total{{reason=\"{reason}\",namespace=\"outage-ns\"}} 0"
            )),
            "reason {reason} must render as a stable zero:\n{outage}"
        );
    }
    // The freshness gauge is still present and non-zero: it did not detect the
    // outage, which is the point.
    assert!(
        outage.contains(
            "ferrum_database_poll_last_completed_timestamp_seconds{namespace=\"outage-ns\"} "
        ),
        "poll freshness must still be exported:\n{outage}"
    );

    let recovered = DatabaseDeltaPollMetrics::with_config_source_flag(db_available.clone());
    db_available.store(true, Ordering::Relaxed);
    assert!(
        recovered.config_source_connected(),
        "recovery on the shared flag must be observable without a metrics call site"
    );
}

/// Each mesh freshness family is one group — HELP, TYPE, then every sample —
/// with no other family's sample between (issue #7145). The federation and
/// remote-discovery blocks used to interleave a timestamp and an age sample
/// per key, which strict OpenMetrics parsers reject.
#[test]
fn mesh_freshness_families_render_as_contiguous_groups() {
    let suffix = format!("{}-{}", std::process::id(), line!());
    for index in 0..2 {
        prometheus_helpers::record_mesh_federation_poll_success(
            format!("fed-{index}-{suffix}.example"),
            1_700_000_000,
        );
        prometheus_helpers::record_mesh_remote_discovery_poll_success(
            format!("remote-{index}-{suffix}"),
            format!("td-{index}-{suffix}.example"),
            1_700_000_000,
        );
    }
    let mut output = String::new();
    prometheus_helpers::render_mesh_observability_metrics(&mut output);
    let lines: Vec<&str> = output.lines().collect();

    for family in [
        "ferrum_mesh_federation_last_success_timestamp_seconds",
        "ferrum_mesh_federation_bundle_age_seconds",
        "ferrum_mesh_remote_discovery_last_success_timestamp_seconds",
        "ferrum_mesh_remote_discovery_endpoint_age_seconds",
    ] {
        let type_line = format!("# TYPE {family} gauge");
        let type_index = lines
            .iter()
            .position(|line| *line == type_line)
            .unwrap_or_else(|| panic!("missing {type_line}:\n{output}"));
        let sample_prefix = format!("{family}{{");
        let samples: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.starts_with(&sample_prefix))
            .map(|(index, _)| index)
            .collect();
        assert!(samples.len() >= 2, "{family} samples missing:\n{output}");
        let expected: Vec<usize> = (type_index + 1..type_index + 1 + samples.len()).collect();
        assert_eq!(
            samples, expected,
            "{family} samples must directly follow its TYPE line:\n{output}"
        );
    }
}

/// Every `(panel title, expr)` pair of a bundled Grafana dashboard, including
/// panels nested in rows.
fn dashboard_panel_exprs(dashboard: &str) -> Vec<(String, String)> {
    fn walk(panels: &[Value], out: &mut Vec<(String, String)>) {
        for panel in panels {
            let title = panel
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            for target in panel
                .get("targets")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or_default()
            {
                if let Some(expr) = target.get("expr").and_then(Value::as_str) {
                    out.push((title.clone(), expr.to_string()));
                }
            }
            if let Some(nested) = panel.get("panels").and_then(Value::as_array) {
                walk(nested, out);
            }
        }
    }
    let doc: Value = serde_json::from_str(dashboard).expect("bundled dashboard is valid JSON");
    let mut out = Vec::new();
    walk(
        doc.get("panels")
            .and_then(Value::as_array)
            .expect("dashboard has panels"),
        &mut out,
    );
    out
}

/// The label selector bodies (`{...}`) of every occurrence of `family` in
/// `expr`, where the family name is followed directly by its selector.
fn metric_selectors<'a>(expr: &'a str, family: &str) -> Vec<&'a str> {
    let needle = format!("{family}{{");
    let mut selectors = Vec::new();
    let mut rest = expr;
    while let Some(start) = rest.find(&needle) {
        let body = &rest[start + needle.len()..];
        let end = body.find('}').expect("selector is closed");
        selectors.push(&body[..end]);
        rest = &body[end..];
    }
    selectors
}

const HBONE_TUNNEL_EXCLUSION: &str = "request_protocol!=\"hbone\"";
const MESH_RED_FAMILIES: &[&str] = &[
    "ferrum_mesh_requests_total",
    "ferrum_mesh_request_duration_ms_bucket",
];

/// In Ambient the destination data plane records one extra RED sample per
/// inbound HBONE CONNECT tunnel (`request_protocol="hbone"`, status 200,
/// duration = tunnel lifetime). The mesh-overview RED aggregates must exclude
/// those samples or request rate, error ratio, latency quantiles and mTLS
/// coverage are skewed. Panels that intentionally show every sample are listed
/// here by title; any other panel reading a RED family must filter.
#[test]
fn mesh_overview_red_queries_exclude_hbone_tunnel_samples() {
    const UNFILTERED_BY_DESIGN: &[&str] = &[
        "Active mesh edges (5m window)",
        "Mesh requests by protocol",
        "Mesh response flags (errors and disconnects)",
    ];
    let mut filtered_selectors = 0;
    for (title, expr) in dashboard_panel_exprs(include_str!(
        "../../../charts/ferrum-mesh/dashboards/mesh-overview.json"
    )) {
        let selectors: Vec<&str> = MESH_RED_FAMILIES
            .iter()
            .flat_map(|family| metric_selectors(&expr, family))
            .collect();
        if UNFILTERED_BY_DESIGN.contains(&title.as_str()) {
            assert!(
                !selectors.is_empty(),
                "exempt panel {title:?} no longer reads a mesh RED family; drop the exemption"
            );
            continue;
        }
        for selector in selectors {
            assert!(
                selector.contains(HBONE_TUNNEL_EXCLUSION),
                "mesh-overview panel {title:?} reads a mesh RED family without \
                 excluding HBONE tunnel samples: {{{selector}}}"
            );
            filtered_selectors += 1;
        }
    }
    // Rate, error ratio (numerator + denominator), edges rate, three latency
    // quantiles, mTLS coverage (numerator + denominator).
    assert_eq!(filtered_selectors, 9);
}

/// Issue #8057: a Sidecar mesh records each call twice, once per side of the
/// hop (`reporter="source"` and `reporter="destination"`). Every mesh-overview
/// query over a RED family pins one side through the `reporter` variable, so
/// no panel sums the two, and the variable offers exactly the two sides with
/// `source` (the only side Ambient application traffic is recorded on) as the
/// default and no "All" option.
#[test]
fn mesh_overview_red_queries_select_one_reporter() {
    const REPORTER_SELECTOR: &str = "reporter=\"$reporter\"";
    let text = include_str!("../../../charts/ferrum-mesh/dashboards/mesh-overview.json");
    let mut selectors_checked = 0;
    for (title, expr) in dashboard_panel_exprs(text) {
        for family in MESH_RED_FAMILIES {
            for selector in metric_selectors(&expr, family) {
                assert!(
                    selector.contains(REPORTER_SELECTOR),
                    "mesh-overview panel {title:?} sums both reporters of {family}: {{{selector}}}"
                );
                selectors_checked += 1;
            }
        }
    }
    // The nine HBONE-filtered selectors plus the three exempt panels.
    assert_eq!(selectors_checked, 12);

    let doc: Value = serde_json::from_str(text).expect("dashboard JSON");
    let variable = doc
        .pointer("/templating/list")
        .and_then(Value::as_array)
        .and_then(|list| list.iter().find(|v| v["name"] == "reporter"))
        .expect("mesh-overview declares a reporter variable");
    assert_eq!(variable["type"], "custom");
    assert_eq!(variable["query"], "source,destination");
    assert_eq!(variable["current"]["value"], "source");
    assert_eq!(variable["includeAll"], false);
    assert_eq!(variable["multi"], false);
}

/// Issue #8057: a policy deny is recorded on both sides of a Sidecar hop, only
/// on the destination for an Ambient CONNECT refusal, and only on the source
/// for a NodeWaypoint capture-leg deny. Neither reporter alone sees them all
/// and summing them double-counts Sidecar, so every policy-deny query and the
/// deny-spike alert sum each reporter per edge and keep the larger.
///
/// The edge is the SPIFFE principal pair, the one identity both sides of a
/// Sidecar hop label identically: the caller's sidecar names the workloads by
/// its app label and the matched route, while the callee's names them by the
/// peer's service account and its own workload, so a workload-keyed edge splits
/// one Sidecar deny into two groups and counts it twice.
#[test]
fn policy_deny_queries_take_the_larger_reporter_per_principal_edge() {
    const EDGE: &str = "source_principal, destination_principal";
    let per_reporter = format!("(reporter, {EDGE})");
    let per_edge = format!("max by ({EDGE})");
    let mut checked = 0;
    for (title, expr) in dashboard_panel_exprs(include_str!(
        "../../../charts/ferrum-mesh/dashboards/policy-deny.json"
    )) {
        if metric_selectors(&expr, "ferrum_mesh_requests_total").is_empty() {
            continue;
        }
        let reporter_sums = expr.matches("sum by (reporter, ").count();
        assert!(
            reporter_sums >= 1 && expr.contains(EDGE) && expr.contains(") (sum by (reporter, "),
            "policy-deny panel {title:?} must group each reporter per edge: {expr}"
        );
        assert_eq!(
            expr.matches("max by (").count(),
            reporter_sums,
            "policy-deny panel {title:?} must take the larger reporter of every per-reporter sum: {expr}"
        );
        assert!(
            expr.contains(&per_edge) || expr.contains(&format!("{EDGE})")),
            "policy-deny panel {title:?} must reduce over the principal edge: {expr}"
        );
        for label in [
            "source_workload",
            "destination_workload",
            "destination_service",
        ] {
            assert!(
                !expr.contains(label),
                "policy-deny panel {title:?} must not key an edge on {label}, which the two \
                 sides of a Sidecar hop label differently: {expr}"
            );
        }
        checked += 1;
    }
    assert!(
        checked >= 7,
        "expected the policy-deny panels, checked {checked}"
    );

    let alert = BUNDLED_PROMETHEUS_RULE_TEMPLATE
        .lines()
        .skip_while(|line| !line.contains("alert: FerrumMeshPolicyDenySpike"))
        .find(|line| line.trim_start().starts_with("expr:"))
        .expect("FerrumMeshPolicyDenySpike has an expr");
    assert!(
        alert.contains(&format!("sum({per_edge} (sum by {per_reporter} (rate(ferrum_mesh_requests_total{{response_code=\"403\"}}[5m]))))")),
        "FerrumMeshPolicyDenySpike must take the larger reporter per principal edge: {alert}"
    );
    assert!(!alert.contains("workload"), "{alert}");
}

/// policy-deny keeps the tunnel samples in its `response_code="403"` panels
/// (an Ambient policy denial is recorded on the destination's CONNECT). Its
/// deny-ratio denominator drops only ACCEPTED tunnels (always status 200), so
/// the ratio is not diluted by them, and keeps refused tunnel attempts, so every
/// deny the numerator counts is also in the denominator and the ratio cannot
/// exceed 1 (or vanish when every CONNECT is denied).
#[test]
fn policy_deny_ratio_denominator_excludes_only_accepted_hbone_tunnels() {
    const REFUSED_TUNNELS: &str = "request_protocol=\"hbone\", response_code!=\"200\"";
    let mut request_lane = 0;
    let mut refused_tunnel_lane = 0;
    let mut deny_numerators = 0;
    for (title, expr) in dashboard_panel_exprs(include_str!(
        "../../../charts/ferrum-mesh/dashboards/policy-deny.json"
    )) {
        for selector in metric_selectors(&expr, "ferrum_mesh_requests_total") {
            if selector.contains("response_code=\"403\"") {
                assert!(
                    !selector.contains("request_protocol"),
                    "policy-deny panel {title:?} drops Ambient CONNECT denials: {{{selector}}}"
                );
                deny_numerators += 1;
            } else if selector.contains(HBONE_TUNNEL_EXCLUSION) {
                request_lane += 1;
            } else {
                assert!(
                    selector.contains(REFUSED_TUNNELS),
                    "policy-deny panel {title:?} divides by accepted HBONE tunnel \
                     samples: {{{selector}}}"
                );
                assert!(
                    expr.contains(" or rate("),
                    "policy-deny panel {title:?} must union the refused-tunnel lane \
                     with `or` so either lane alone still yields a denominator"
                );
                refused_tunnel_lane += 1;
            }
        }
    }
    assert_eq!((request_lane, refused_tunnel_lane), (1, 1));
    assert!(deny_numerators >= 7);
}
