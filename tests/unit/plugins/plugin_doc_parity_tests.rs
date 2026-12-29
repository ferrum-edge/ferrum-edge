//! DOC-05 parity: built-in registry, execution-order table, and protocol matrix.
//!
//! Canonical sources:
//! - names / failure policy: `BUILTIN_PLUGIN_REGISTRATIONS`
//! - classification / documented phases / matrix capability / rationale:
//!   `BUILTIN_PLUGIN_PARITY_META`
//! - live priority / default `supported_protocols()`: constructed `Plugin` trait
//!
//! Checked-in `docs/plugin_execution_order.md` tables must stay set-equal with
//! those sources (no missing, extra, duplicate, or stale name/priority/protocol
//! cells).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use ferrum_edge::plugins::utils::metadata_redaction::BUILTIN_SAFE_METADATA_KEYS;
use ferrum_edge::plugins::{
    BUILTIN_PLUGIN_PARITY_META, BUILTIN_PLUGIN_REGISTRATIONS, BuiltinPluginClassification,
    ProxyProtocol, builtin_plugin_parity_meta, create_plugin,
};

use super::minimal_plugin_config;

const EXECUTION_ORDER_DOC: &str = include_str!("../../../docs/plugin_execution_order.md");
const PLUGIN_REFERENCE_DOC: &str = include_str!("../../../docs/plugins.md");

/// Detail pages that repeat the phase line of the plugin reference.
const PLUGIN_GUIDES: &[(&str, &str)] = &[
    (
        "a2a_gateway",
        include_str!("../../../docs/plugins/a2a_gateway.md"),
    ),
    (
        "ai_federation",
        include_str!("../../../docs/plugins/ai_federation.md"),
    ),
    (
        "ai_rate_limiter",
        include_str!("../../../docs/plugins/ai_rate_limiter.md"),
    ),
    (
        "ai_semantic_cache",
        include_str!("../../../docs/plugins/ai_semantic_cache.md"),
    ),
    (
        "ai_semantic_firewall",
        include_str!("../../../docs/plugins/ai_semantic_firewall.md"),
    ),
    (
        "ai_stream_router",
        include_str!("../../../docs/plugins/ai_stream_router.md"),
    ),
    (
        "ai_transcript_audit",
        include_str!("../../../docs/plugins/ai_transcript_audit.md"),
    ),
    (
        "mcp_gateway",
        include_str!("../../../docs/plugins/mcp_gateway.md"),
    ),
    (
        "mesh_route_dispatch",
        include_str!("../../../docs/plugins/mesh_route_dispatch.md"),
    ),
    (
        "serverless_function",
        include_str!("../../../docs/plugins/serverless_function.md"),
    ),
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct OrderRow {
    index: usize,
    name: String,
    priority: u16,
    active_phases: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MatrixRow {
    name: String,
    protocols: HashSet<ProxyProtocol>,
    config_only_dashes: bool,
    rationale: String,
}

fn parse_complete_order_table(doc: &str) -> Vec<OrderRow> {
    let section = doc
        .split("## Complete Execution Order")
        .nth(1)
        .expect("Complete Execution Order section");
    let table = section
        .split("### Config-only and reserved inventory rows")
        .next()
        .expect("order table before config-only subsection");
    let mut rows = Vec::new();
    let mut seen_header = false;
    for line in table.lines() {
        if line.starts_with("| # | Plugin") {
            seen_header = true;
            continue;
        }
        if !seen_header || line.starts_with("|---") {
            continue;
        }
        if !line.starts_with('|') {
            break;
        }
        let cols: Vec<_> = line
            .trim()
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        assert_eq!(
            cols.len(),
            4,
            "complete-order row must have 4 columns: {line}"
        );
        let index: usize = cols[0].parse().expect("order index");
        let name = cols[1].trim_matches('`').to_string();
        let priority: u16 = cols[2].parse().expect("order priority");
        rows.push(OrderRow {
            index,
            name,
            priority,
            active_phases: cols[3].to_string(),
        });
    }
    assert!(!rows.is_empty(), "complete-order table must not be empty");
    rows
}

fn parse_protocol_matrix(doc: &str) -> Vec<MatrixRow> {
    let section = doc
        .split("### Per-Plugin Protocol Matrix")
        .nth(1)
        .expect("Per-Plugin Protocol Matrix section");
    let mut rows = Vec::new();
    let mut seen_header = false;
    for line in section.lines() {
        if line.starts_with("| Plugin | Http") {
            seen_header = true;
            continue;
        }
        if !seen_header || line.starts_with("|---") || line.starts_with("|--------") {
            continue;
        }
        if !line.starts_with('|') {
            break;
        }
        let cols: Vec<_> = line
            .trim()
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        assert_eq!(
            cols.len(),
            7,
            "protocol-matrix row must have 7 columns: {line}"
        );
        let name = cols[0].trim_matches('`').to_string();
        let cells = &cols[1..6];
        let config_only_dashes = cells.iter().all(|c| *c == "—");
        let mut protocols = HashSet::new();
        if !config_only_dashes {
            for (cell, protocol) in cells.iter().zip([
                ProxyProtocol::Http,
                ProxyProtocol::Grpc,
                ProxyProtocol::WebSocket,
                ProxyProtocol::Tcp,
                ProxyProtocol::Udp,
            ]) {
                match *cell {
                    "✓" => {
                        protocols.insert(protocol);
                    }
                    "" => {}
                    other => panic!("unexpected protocol cell {other:?} for {name}"),
                }
            }
        }
        rows.push(MatrixRow {
            name,
            protocols,
            config_only_dashes,
            rationale: cols[6].to_string(),
        });
    }
    assert!(!rows.is_empty(), "protocol matrix must not be empty");
    rows
}

fn protocols_set(protocols: &[ProxyProtocol]) -> HashSet<ProxyProtocol> {
    protocols.iter().copied().collect()
}

fn assert_unique_names(label: &str, names: impl IntoIterator<Item = String>) {
    let mut seen = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    for name in names {
        if !seen.insert(name.clone()) {
            duplicates.insert(name);
        }
    }
    assert!(
        duplicates.is_empty(),
        "{label} has duplicate plugin names: {duplicates:?}"
    );
}

#[test]
fn builtin_parity_meta_matches_registry_set() {
    let registry: BTreeSet<_> = BUILTIN_PLUGIN_REGISTRATIONS
        .iter()
        .map(|r| r.name)
        .collect();
    let meta: BTreeSet<_> = BUILTIN_PLUGIN_PARITY_META.iter().map(|m| m.name).collect();

    assert_unique_names(
        "BUILTIN_PLUGIN_REGISTRATIONS",
        BUILTIN_PLUGIN_REGISTRATIONS
            .iter()
            .map(|r| r.name.to_string()),
    );
    assert_unique_names(
        "BUILTIN_PLUGIN_PARITY_META",
        BUILTIN_PLUGIN_PARITY_META
            .iter()
            .map(|m| m.name.to_string()),
    );
    assert_eq!(
        registry,
        meta,
        "parity meta must be set-equal with BUILTIN_PLUGIN_REGISTRATIONS; missing={:?} extra={:?}",
        registry.difference(&meta).copied().collect::<Vec<_>>(),
        meta.difference(&registry).copied().collect::<Vec<_>>()
    );

    for entry in BUILTIN_PLUGIN_PARITY_META {
        assert_eq!(
            builtin_plugin_parity_meta(entry.name),
            Some(entry),
            "lookup must return canonical parity metadata for {}",
            entry.name
        );
    }
    assert!(
        builtin_plugin_parity_meta("__missing_builtin_plugin__").is_none(),
        "lookup must reject names outside the built-in parity inventory"
    );

    let mut priorities = BTreeMap::new();
    for entry in BUILTIN_PLUGIN_PARITY_META {
        if let Some(prev) = priorities.insert(entry.priority, entry.name) {
            panic!(
                "duplicate documented priority {} for {prev} and {}",
                entry.priority, entry.name
            );
        }
    }
}

#[tokio::test]
async fn complete_order_table_matches_parity_meta_and_runtime_priority() {
    // ENV_LOCK first: `PluginCache` builds take the registry serializer while
    // env-guarded tests hold ENV_LOCK, so ENV_LOCK is always the outer lock.
    let _basic_auth_secret = super::plugin_utils::basic_auth_test_secret_guard();
    let _registry = super::plugin_utils::log_schema_registry_guard();
    let rows = parse_complete_order_table(EXECUTION_ORDER_DOC);
    assert_unique_names("complete-order table", rows.iter().map(|r| r.name.clone()));

    let meta_by_name: BTreeMap<_, _> = BUILTIN_PLUGIN_PARITY_META
        .iter()
        .map(|m| (m.name, m))
        .collect();
    let doc_names: BTreeSet<_> = rows.iter().map(|r| r.name.as_str()).collect();
    let meta_names: BTreeSet<_> = meta_by_name.keys().copied().collect();
    assert_eq!(
        doc_names,
        meta_names,
        "complete-order names drifted; missing={:?} extra={:?}",
        meta_names
            .difference(&doc_names)
            .copied()
            .collect::<Vec<_>>(),
        doc_names
            .difference(&meta_names)
            .copied()
            .collect::<Vec<_>>()
    );

    for (idx, row) in rows.iter().enumerate() {
        assert_eq!(
            row.index,
            idx + 1,
            "complete-order row numbers must be dense"
        );
        let meta = meta_by_name[row.name.as_str()];
        assert_eq!(
            row.priority, meta.priority,
            "{} complete-order priority drifted from parity meta",
            row.name
        );
        assert_eq!(
            row.active_phases, meta.active_phases,
            "{} active phases drifted from parity meta",
            row.name
        );

        let mut config = minimal_plugin_config(&row.name);
        if row.name == "proxy_alerts" {
            // This capability is conditional on the selected alert-rule family.
            config["rules"] = serde_json::json!([{
                "name": "disconnects",
                "type": "stream_disconnect_cause",
                "causes": ["backend_error"],
                "threshold_count": 1,
                "channels": ["ops"]
            }]);
        }
        let plugin = create_plugin(&row.name, &config)
            .unwrap_or_else(|e| panic!("create_plugin({}) failed: {e}", row.name))
            .unwrap_or_else(|| panic!("create_plugin({}) returned None", row.name));
        if plugin.requires_ws_disconnect_hooks() {
            for (source, phases) in [
                ("parity metadata", meta.active_phases),
                ("execution-order documentation", row.active_phases.as_str()),
            ] {
                assert!(
                    phases
                        .split(',')
                        .any(|phase| phase.trim() == "on_ws_disconnect"),
                    "{} requires WebSocket disconnect hooks but {source} omits on_ws_disconnect",
                    row.name
                );
            }
        }
        assert_eq!(
            plugin.priority(),
            meta.priority,
            "{} live Plugin::priority() drifted from parity meta / docs",
            row.name
        );
    }

    let priorities: Vec<_> = rows.iter().map(|r| r.priority).collect();
    let mut sorted = priorities.clone();
    sorted.sort_unstable();
    assert_eq!(
        priorities, sorted,
        "complete-order table must be sorted by ascending priority"
    );
}

/// The phase cell of a `**Priority:** … · **Phases:** … · **Protocols:** …`
/// line, without its backticks.
fn reference_phase_cell(line: &str) -> Option<String> {
    let (_, rest) = line.split_once("**Phases:** ")?;
    let cell = rest.split(" · **").next().unwrap_or(rest);
    Some(cell.replace('`', ""))
}

fn assert_reference_phases(source: &str, plugin: &str, phases: &str) {
    let meta = builtin_plugin_parity_meta(plugin)
        .unwrap_or_else(|| panic!("{source} documents phases for unknown plugin {plugin}"));
    // A row without lifecycle hooks carries prose instead of a phase list.
    if meta.active_phases.starts_with('(') {
        assert!(
            phases.contains("no lifecycle hooks"),
            "{source} lists phases for {plugin}, which has no lifecycle hooks"
        );
        return;
    }
    assert_eq!(
        phases, meta.active_phases,
        "{plugin} phase line in {source} drifted from parity meta"
    );
}

#[test]
fn plugin_reference_phase_lines_match_parity_meta() {
    let mut current = None;
    let mut documented = Vec::new();
    for line in PLUGIN_REFERENCE_DOC.lines() {
        if let Some((name, _)) = line
            .strip_prefix("### `")
            .and_then(|rest| rest.split_once('`'))
        {
            current = Some(name);
        }
        if let Some(phases) = reference_phase_cell(line) {
            let plugin =
                current.unwrap_or_else(|| panic!("phase line outside a plugin section: {line}"));
            assert_reference_phases("docs/plugins.md", plugin, &phases);
            documented.push(plugin.to_string());
        }
    }
    assert_unique_names("plugin reference phase lines", documented.iter().cloned());
    let documented: BTreeSet<_> = documented.iter().map(String::as_str).collect();
    let expected: BTreeSet<_> = BUILTIN_PLUGIN_PARITY_META.iter().map(|m| m.name).collect();
    assert_eq!(
        documented, expected,
        "every built-in needs one phase line in docs/plugins.md"
    );

    for (plugin, guide) in PLUGIN_GUIDES {
        let phases = guide
            .lines()
            .find_map(reference_phase_cell)
            .unwrap_or_else(|| panic!("docs/plugins/{plugin}.md has no phase line"));
        assert_reference_phases(&format!("docs/plugins/{plugin}.md"), plugin, &phases);
    }
}

const MCP_GATEWAY_SOURCE: &str = include_str!("../../../src/plugins/mcp_gateway.rs");

fn mcp_gateway_guide() -> &'static str {
    PLUGIN_GUIDES
        .iter()
        .find_map(|(plugin, guide)| (*plugin == "mcp_gateway").then_some(*guide))
        .expect("mcp_gateway guide")
}

/// The lines under `heading`, up to the next `## ` heading.
fn guide_section<'a>(guide: &'a str, heading: &str) -> Vec<&'a str> {
    let mut lines = guide.lines().skip_while(|line| *line != heading);
    assert!(
        lines.next().is_some(),
        "mcp_gateway guide has no section {heading}"
    );
    lines.take_while(|line| !line.starts_with("## ")).collect()
}

#[test]
fn mcp_gateway_guide_lists_every_json_rpc_code() {
    let mut codes = BTreeSet::new();
    for line in MCP_GATEWAY_SOURCE.lines() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        for (start, _) in line.match_indices("-32") {
            let code: String = line[start + 1..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            if code.len() == 5 {
                codes.insert(format!("-{code}"));
            }
        }
    }
    assert!(
        codes.contains("-32600") && codes.contains("-32014"),
        "the source scan found no JSON-RPC codes: {codes:?}"
    );

    let section = guide_section(mcp_gateway_guide(), "## JSON-RPC errors");
    for code in codes {
        assert!(
            section
                .iter()
                .any(|line| line.starts_with(&format!("| `{code}` |"))),
            "docs/plugins/mcp_gateway.md does not list JSON-RPC code {code}"
        );
    }
}

#[test]
fn mcp_gateway_guide_lists_every_transaction_metadata_key() {
    // Routing state of the gateway itself. The guide names these by prefix.
    let internal = |key: &str| {
        key.starts_with("mcp.rewrite.")
            || key.starts_with("mcp.response_rewrite.")
            || key.starts_with("mcp.needs_")
    };
    let keys: BTreeSet<&str> = BUILTIN_SAFE_METADATA_KEYS
        .iter()
        .copied()
        .filter(|key| key.starts_with("mcp.") && !internal(key))
        // Allow-listed, but no code writes it.
        .filter(|key| *key != "mcp.tool_name")
        .collect();
    assert!(!keys.is_empty(), "the allowlist has no mcp.* keys");

    let section = guide_section(mcp_gateway_guide(), "## Transaction metadata");
    for key in keys {
        assert!(
            section
                .iter()
                .any(|line| line.starts_with("| ") && line.contains(&format!("`{key}`"))),
            "docs/plugins/mcp_gateway.md does not list transaction metadata key {key}"
        );
    }
}

#[tokio::test]
async fn protocol_matrix_matches_parity_meta_and_runtime_protocols() {
    // ENV_LOCK first: `PluginCache` builds take the registry serializer while
    // env-guarded tests hold ENV_LOCK, so ENV_LOCK is always the outer lock.
    let _basic_auth_secret = super::plugin_utils::basic_auth_test_secret_guard();
    let _registry = super::plugin_utils::log_schema_registry_guard();
    let rows = parse_protocol_matrix(EXECUTION_ORDER_DOC);
    assert_unique_names("protocol matrix", rows.iter().map(|r| r.name.clone()));

    let meta_by_name: BTreeMap<_, _> = BUILTIN_PLUGIN_PARITY_META
        .iter()
        .map(|m| (m.name, m))
        .collect();
    let doc_names: BTreeSet<_> = rows.iter().map(|r| r.name.as_str()).collect();
    let meta_names: BTreeSet<_> = meta_by_name.keys().copied().collect();
    assert_eq!(
        doc_names,
        meta_names,
        "protocol-matrix names drifted; missing={:?} extra={:?}",
        meta_names
            .difference(&doc_names)
            .copied()
            .collect::<Vec<_>>(),
        doc_names
            .difference(&meta_names)
            .copied()
            .collect::<Vec<_>>()
    );

    for row in &rows {
        let meta = meta_by_name[row.name.as_str()];
        assert_eq!(
            row.rationale, meta.protocol_rationale,
            "{} protocol rationale drifted from parity meta",
            row.name
        );

        match meta.classification {
            BuiltinPluginClassification::ConfigOnly => {
                assert!(
                    row.config_only_dashes,
                    "{} is ConfigOnly and must use — in every protocol column",
                    row.name
                );
                assert!(
                    meta.matrix_protocols.is_empty(),
                    "{} ConfigOnly parity meta must use an empty matrix_protocols slice",
                    row.name
                );
                assert!(
                    row.rationale.starts_with("Config-only:"),
                    "{} ConfigOnly rationale must start with 'Config-only:'",
                    row.name
                );
            }
            BuiltinPluginClassification::Reserved => {
                assert!(
                    !row.config_only_dashes,
                    "{} is Reserved and must keep ordinary protocol checkmarks",
                    row.name
                );
                assert!(
                    row.rationale.starts_with("Reserved/"),
                    "{} Reserved rationale must start with 'Reserved/'",
                    row.name
                );
                assert_eq!(
                    row.protocols,
                    protocols_set(meta.matrix_protocols),
                    "{} matrix checkmarks drifted from parity meta",
                    row.name
                );
            }
            BuiltinPluginClassification::Public => {
                assert!(
                    !row.config_only_dashes,
                    "{} is Public and must not use config-only dashes",
                    row.name
                );
                assert_eq!(
                    row.protocols,
                    protocols_set(meta.matrix_protocols),
                    "{} matrix checkmarks drifted from parity meta",
                    row.name
                );
            }
        }

        let config = minimal_plugin_config(&row.name);
        let plugin = create_plugin(&row.name, &config)
            .unwrap_or_else(|e| panic!("create_plugin({}) failed: {e}", row.name))
            .unwrap_or_else(|| panic!("create_plugin({}) returned None", row.name));
        let live = protocols_set(plugin.supported_protocols());

        match meta.classification {
            BuiltinPluginClassification::ConfigOnly => {
                // Config-only plugins may still inherit the trait default
                // protocol list; the matrix documents non-applicability.
            }
            _ if row.name == "waf" => {
                // Documented capability envelope includes optional stream
                // inspection; minimal config attaches HTTP-family only.
                assert!(
                    live.is_subset(&row.protocols),
                    "waf live protocols {live:?} must be a subset of documented capability {:?}",
                    row.protocols
                );
                assert!(
                    live.contains(&ProxyProtocol::Http)
                        && live.contains(&ProxyProtocol::Grpc)
                        && live.contains(&ProxyProtocol::WebSocket),
                    "waf minimal config must remain HTTP-family"
                );
            }
            _ if row.name == "ai_transcript_audit" => {
                // Documented capability envelope includes descriptor-based
                // native gRPC payload capture, which is opt-in through the
                // `grpc` block; the minimal config attaches HTTP only.
                assert!(
                    live.is_subset(&row.protocols),
                    "ai_transcript_audit live protocols {live:?} must be a subset of documented capability {:?}",
                    row.protocols
                );
                assert!(
                    live.contains(&ProxyProtocol::Http),
                    "ai_transcript_audit minimal config must remain HTTP-capable"
                );
            }
            _ if row.name == "ai_response_guard" => {
                // Documented capability envelope includes descriptor-based
                // native gRPC inspection, which is opt-in through the `grpc`
                // block; the minimal config attaches HTTP only.
                assert!(
                    live.is_subset(&row.protocols),
                    "ai_response_guard live protocols {live:?} must be a subset of documented capability {:?}",
                    row.protocols
                );
                assert!(
                    live.contains(&ProxyProtocol::Http),
                    "ai_response_guard minimal config must remain HTTP-capable"
                );
            }
            _ => {
                assert_eq!(
                    live, row.protocols,
                    "{} live supported_protocols() drifted from protocol matrix",
                    row.name
                );
            }
        }
    }
}

/// Built-ins that run on plain HTTP, skip native gRPC or WebSocket, and may leave
/// that request to the backend. Each needs a reason why the route does not rely
/// on it to admit a request.
const UNGATED_PARTIAL_PROTOCOL_BUILTINS: &[(&str, &str)] = &[
    ("a2a_gateway", "gates once it carries a deny policy"),
    ("ai_federation", "routes the JSON POST it claims"),
    ("ai_prompt_compressor", "rewrites prompts"),
    ("ai_response_guard", "judges responses"),
    ("ai_semantic_cache", "answers from a cache"),
    ("ai_stream_router", "routes the JSON POST it claims"),
    ("ai_token_metrics", "observes"),
    ("ai_transcript_audit", "observes by default"),
    ("body_validator", "judges bodies; an upgrade carries none"),
    ("compression", "transcodes bodies"),
    ("cors", "WebSocket origins have allowed_ws_origins"),
    ("grpc_web", "translates gRPC-Web"),
    ("load_testing", "starts only on its own header"),
    ("request_deduplication", "gates with enforce_required"),
    ("request_mirror", "copies traffic"),
    (
        "request_size_limiting",
        "ws_message_size_limiting bounds frames",
    ),
    ("response_caching", "answers from a cache"),
    (
        "response_mock",
        "leaves native gRPC to the backend by design",
    ),
    ("response_size_limiting", "judges responses"),
    ("response_transformer", "rewrites responses"),
    ("spec_expose", "answers only its own path"),
];

/// A client chooses the request flavor, so a built-in that skips one either
/// makes the route refuse it (`gates_request_admission`) or is listed above.
#[tokio::test]
async fn every_partial_protocol_builtin_gates_admission_or_says_why_not() {
    let _basic_auth_secret = super::plugin_utils::basic_auth_test_secret_guard();
    let _registry = super::plugin_utils::log_schema_registry_guard();

    for meta in BUILTIN_PLUGIN_PARITY_META {
        if meta.classification == BuiltinPluginClassification::ConfigOnly {
            continue;
        }
        let plugin = create_plugin(meta.name, &minimal_plugin_config(meta.name))
            .unwrap_or_else(|e| panic!("create_plugin({}) failed: {e}", meta.name))
            .unwrap_or_else(|| panic!("create_plugin({}) returned None", meta.name));
        let protocols = plugin.supported_protocols();
        let skips_a_flavor = protocols.contains(&ProxyProtocol::Http)
            && !(protocols.contains(&ProxyProtocol::Grpc)
                && protocols.contains(&ProxyProtocol::WebSocket));
        assert!(
            !skips_a_flavor
                || plugin.gates_request_admission()
                || UNGATED_PARTIAL_PROTOCOL_BUILTINS
                    .iter()
                    .any(|(name, _)| *name == meta.name),
            "{} runs on HTTP but skips native gRPC or WebSocket: override \
             gates_request_admission(), or list it with the reason it is not \
             request-admission policy",
            meta.name
        );
    }
}

#[test]
fn special_inventory_classifications_are_documented() {
    let schema = BUILTIN_PLUGIN_PARITY_META
        .iter()
        .find(|m| m.name == "transaction_log_schema")
        .expect("transaction_log_schema meta");
    assert_eq!(
        schema.classification,
        BuiltinPluginClassification::ConfigOnly
    );
    assert_eq!(schema.priority, 9999);

    let bpf = BUILTIN_PLUGIN_PARITY_META
        .iter()
        .find(|m| m.name == "__mesh_bpf_metrics")
        .expect("__mesh_bpf_metrics meta");
    assert_eq!(bpf.classification, BuiltinPluginClassification::Reserved);
    assert_eq!(bpf.priority, 9365);

    assert!(
        EXECUTION_ORDER_DOC.contains("schema registration has explicit ordering\nsemantics")
            || EXECUTION_ORDER_DOC.contains("schema registration has explicit ordering semantics"),
        "docs must explain why transaction_log_schema retains ordering semantics"
    );
    assert!(
        EXECUTION_ORDER_DOC.contains("reserved, mesh-auto-injected plugin"),
        "docs must explain why __mesh_bpf_metrics is reserved/auto-injected"
    );
    assert!(
        EXECUTION_ORDER_DOC.contains("### Config-only and reserved inventory rows"),
        "docs must keep the config-only/reserved inventory subsection"
    );
}

// ---------------------------------------------------------------------------
// Response-body production declarations (GHSA-pwcm-6rh8-f2gh).
//
// The buffered normalize/transform phases reserve a retained-response window
// only for plugins that can produce a replacement body, and refuse to invoke a
// plugin that declares no bounded construction contract. Both decisions read
// one table, so the table has to stay true.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn response_body_production_declarations_match_the_built_in_producers() {
    let _registry = super::plugin_utils::log_schema_registry_guard();
    use ferrum_edge::plugins::ResponseBodyProduction;
    use ferrum_edge::plugins::builtin_parity::{
        BUILTIN_RESPONSE_BODY_PRODUCERS, declared_response_body_production,
    };

    let inventory: BTreeSet<_> = BUILTIN_PLUGIN_PARITY_META.iter().map(|m| m.name).collect();
    for producer in BUILTIN_RESPONSE_BODY_PRODUCERS {
        assert!(
            inventory.contains(producer),
            "{producer} is declared a response-body producer but is not a \
             built-in plugin"
        );
        assert_eq!(
            declared_response_body_production(producer),
            ResponseBodyProduction::BoundedByRetainedCeiling,
            "{producer} must declare the bounded construction contract"
        );
    }

    // Anything the gateway cannot prove — every out-of-tree plugin — is
    // fail-closed, so an undeclared rewriter is refused rather than invoked.
    assert_eq!(
        declared_response_body_production("__custom_out_of_tree_plugin__"),
        ResponseBodyProduction::Undeclared,
        "an unknown plugin must be treated as potentially rewriting AND \
         potentially unbounded"
    );

    // Every other built-in is a proven non-producer, and its live `Plugin`
    // implementation must agree: a minimal-config instance must return `None`
    // from both producer hooks, because no window is reserved on its account.
    let headers = std::collections::HashMap::new();
    for entry in BUILTIN_PLUGIN_PARITY_META {
        let declared = declared_response_body_production(entry.name);
        if BUILTIN_RESPONSE_BODY_PRODUCERS.contains(&entry.name) {
            continue;
        }
        assert_eq!(
            declared,
            ResponseBodyProduction::Never,
            "{} is a built-in, so it must declare one of the two proven states",
            entry.name
        );

        let config = minimal_plugin_config(entry.name);
        let Ok(Some(plugin)) = create_plugin(entry.name, &config) else {
            continue;
        };
        assert_eq!(
            plugin.response_body_production(),
            ResponseBodyProduction::Never,
            "{} live declaration drifted from the table",
            entry.name
        );
        assert!(
            plugin
                .transform_response_body(br#"{"a":1}"#, Some("application/json"), &headers)
                .await
                .is_none(),
            "{} declares it never replaces a response body, so nothing reserves \
             a window for it; returning bytes here would be refused at runtime",
            entry.name
        );
    }
}

// ---------------------------------------------------------------------------
// `websocket_permessage_deflate: passthrough` admission refuses every built-in
// in `BUILTIN_WEBSOCKET_FRAMING_PLUGINS` without constructing it, and trusts
// every other built-in to never need the parsed relay. Both halves of that
// declaration have to stay true (issue #5769).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn websocket_framing_declarations_match_the_built_in_frame_plugins() {
    // Same guards (and lock order) as the protocol-matrix test, which proves
    // every built-in constructs from `minimal_plugin_config` under them.
    let _basic_auth_secret = super::plugin_utils::basic_auth_test_secret_guard();
    let _registry = super::plugin_utils::log_schema_registry_guard();
    use ferrum_edge::plugins::BUILTIN_WEBSOCKET_FRAMING_PLUGINS;

    let inventory: BTreeSet<_> = BUILTIN_PLUGIN_PARITY_META.iter().map(|m| m.name).collect();
    for member in BUILTIN_WEBSOCKET_FRAMING_PLUGINS {
        assert!(
            inventory.contains(member),
            "{member} is declared a WebSocket framing plugin but is not a built-in plugin"
        );
    }

    for entry in BUILTIN_PLUGIN_PARITY_META {
        let declared = BUILTIN_WEBSOCKET_FRAMING_PLUGINS.contains(&entry.name);
        let documents_frame_policy = entry.active_phases.contains("on_ws_frame")
            || entry.active_phases.contains("parser-level");
        assert!(
            declared || !documents_frame_policy,
            "{} documents WebSocket frame/parser policy but is missing from \
             BUILTIN_WEBSOCKET_FRAMING_PLUGINS",
            entry.name
        );
        if declared {
            continue;
        }

        // Every non-framing built-in must construct, so this drift check can
        // never pass while silently checking nothing.
        let config = minimal_plugin_config(entry.name);
        let plugin = create_plugin(entry.name, &config)
            .unwrap_or_else(|e| panic!("create_plugin({}) failed: {e}", entry.name))
            .unwrap_or_else(|| panic!("create_plugin({}) returned None", entry.name));
        assert!(
            !plugin.requires_websocket_framing(),
            "{} requires the parsed WebSocket relay but is missing from \
             BUILTIN_WEBSOCKET_FRAMING_PLUGINS, so passthrough admission would accept it",
            entry.name
        );
    }
}

// ---------------------------------------------------------------------------
// Built-in trust follows the registered type, never the reported name (issue
// #6022). Every registration must construct a type the trust table knows, or
// the built-in would silently lose its audited declarations.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn every_built_in_registration_constructs_a_trusted_type() {
    // Same guards (and lock order) as the protocol-matrix test, which proves
    // every built-in constructs from `minimal_plugin_config` under them.
    let _basic_auth_secret = super::plugin_utils::basic_auth_test_secret_guard();
    let _registry = super::plugin_utils::log_schema_registry_guard();
    use ferrum_edge::plugins::is_builtin_plugin;

    for registration in BUILTIN_PLUGIN_REGISTRATIONS {
        let config = minimal_plugin_config(registration.name);
        let plugin = create_plugin(registration.name, &config)
            .unwrap_or_else(|e| panic!("create_plugin({}) failed: {e}", registration.name))
            .unwrap_or_else(|| panic!("create_plugin({}) returned None", registration.name));
        assert!(
            is_builtin_plugin(plugin.as_ref()),
            "{} constructs a type missing from the built-in trust table",
            registration.name
        );
    }
}

// ---------------------------------------------------------------------------
// Documented active phases follow the hooks a built-in actually implements
// (issue #6255). The phase cell is a prose inventory, so a hook override can
// land without its phase (or a phase can outlive its hook) while the exact
// doc/metadata string comparison above still passes. These plugins' hook sets
// are pinned structurally against their `impl Plugin` blocks in both
// directions: every listed hook is overridden and documented, every
// overridden lifecycle hook is listed, and every documented phase is backed
// by a listed hook.
// ---------------------------------------------------------------------------

/// `Plugin` trait methods that are lifecycle hooks (not capability
/// declarations). An override of any of these must appear in the table below.
const LIFECYCLE_HOOKS: &[&str] = &[
    "on_request_received",
    "authenticate",
    "authorize",
    "on_backend_path_resolved",
    "before_proxy",
    "transform_request_body",
    "transform_request_body_with_context",
    "enforce_final_backend_header_policy",
    "on_final_request_body",
    "on_final_request_body_with_context",
    "after_proxy",
    "apply_websocket_handshake_response_headers",
    "on_final_response_headers",
    "normalize_response_body_with_context",
    "on_response_body",
    "transform_response_body",
    "transform_response_body_with_context",
    "on_response_body_transformed",
    "on_final_response_body",
    "on_response_committed",
    "on_response_stream_selected",
    "response_stream_inspector",
    "on_response_stream_terminated",
    "log",
    "on_ws_frame",
    "on_ws_policy_close",
    "prepare_ws_frame_delivery",
    "emit_ws_frame_delivery",
    "on_ws_disconnect",
    "on_stream_connect",
    "on_stream_disconnect",
    "on_udp_datagram",
];

struct OperationalPhaseDeclaration {
    plugin: &'static str,
    source: &'static str,
    /// `(overridden Plugin trait method, documented active phase)`.
    hooks: &'static [(&'static str, &'static str)],
}

const OPERATIONAL_PHASE_DECLARATIONS: &[OperationalPhaseDeclaration] = &[
    OperationalPhaseDeclaration {
        plugin: "jwks_auth",
        source: include_str!("../../../src/plugins/jwks_auth.rs"),
        hooks: &[
            ("authenticate", "authenticate"),
            // Claim-header publication.
            ("before_proxy", "before_proxy"),
        ],
    },
    OperationalPhaseDeclaration {
        plugin: "ai_stream_router",
        source: include_str!("../../../src/plugins/ai_stream_router.rs"),
        hooks: &[
            ("before_proxy", "before_proxy"),
            (
                "transform_request_body_with_context",
                "transform_request_body",
            ),
            (
                "enforce_final_backend_header_policy",
                "enforce_final_backend_header_policy",
            ),
            (
                "on_final_request_body_with_context",
                "on_final_request_body",
            ),
            (
                "normalize_response_body_with_context",
                "normalize_response_body",
            ),
            // Provider-response header normalization.
            ("after_proxy", "after_proxy"),
            ("response_stream_inspector", "response_stream_inspector"),
        ],
    },
    OperationalPhaseDeclaration {
        plugin: "a2a_gateway",
        source: include_str!("../../../src/plugins/a2a_gateway.rs"),
        hooks: &[
            ("before_proxy", "before_proxy"),
            ("on_backend_path_resolved", "on_backend_path_resolved"),
            (
                "on_final_request_body_with_context",
                "on_final_request_body",
            ),
            ("after_proxy", "after_proxy"),
            (
                "normalize_response_body_with_context",
                "normalize_response_body",
            ),
            ("on_response_body", "on_response_body"),
            (
                "transform_response_body_with_context",
                "transform_response_body",
            ),
            // Per-replacement callback of the transform phase, not a phase.
            ("on_response_body_transformed", "transform_response_body"),
            ("on_final_response_body", "on_final_response_body"),
            ("response_stream_inspector", "response_stream_inspector"),
            // Terminal stream observations.
            (
                "on_response_stream_terminated",
                "on_response_stream_terminated",
            ),
        ],
    },
    OperationalPhaseDeclaration {
        plugin: "ai_rate_limiter",
        source: include_str!("../../../src/plugins/ai_rate_limiter.rs"),
        hooks: &[
            ("before_proxy", "before_proxy"),
            // Conditional final-body classification.
            (
                "on_final_request_body_with_context",
                "on_final_request_body_with_context",
            ),
            ("after_proxy", "after_proxy"),
            ("on_response_body", "on_response_body"),
            ("response_stream_inspector", "response_stream_inspector"),
            (
                "on_response_stream_terminated",
                "on_response_stream_terminated",
            ),
        ],
    },
    OperationalPhaseDeclaration {
        plugin: "ws_frame_logging",
        source: include_str!("../../../src/plugins/ws_frame_logging.rs"),
        hooks: &[
            // Final policy Close decisions, reported once after the full
            // frame pass whatever this plugin's priority.
            ("on_ws_policy_close", "on_ws_policy_close"),
            // Delivery observations after a successful destination send.
            ("prepare_ws_frame_delivery", "prepare_ws_frame_delivery"),
            ("emit_ws_frame_delivery", "emit_ws_frame_delivery"),
            ("on_ws_disconnect", "on_ws_disconnect"),
        ],
    },
    OperationalPhaseDeclaration {
        plugin: "rate_limiting",
        source: include_str!("../../../src/plugins/rate_limiting.rs"),
        hooks: &[
            ("on_request_received", "on_request_received (IP mode)"),
            ("authorize", "authorize (consumer mode)"),
            ("before_proxy", "before_proxy"),
            // `mcp_tool_calls` over a coded body whose label is not JSON.
            (
                "on_final_request_body_with_context",
                "on_final_request_body",
            ),
            ("after_proxy", "after_proxy"),
            (
                "apply_websocket_handshake_response_headers",
                "apply_websocket_handshake_response_headers",
            ),
            ("on_stream_connect", "on_stream_connect"),
        ],
    },
    OperationalPhaseDeclaration {
        plugin: "ai_transcript_audit",
        source: include_str!("../../../src/plugins/ai_transcript_audit.rs"),
        hooks: &[
            ("before_proxy", "before_proxy"),
            // Enrollment of native gRPC calls with a `grpc` block.
            ("on_backend_path_resolved", "on_backend_path_resolved"),
            (
                "on_final_request_body_with_context",
                "on_final_request_body",
            ),
            ("after_proxy", "after_proxy"),
            ("on_final_response_body", "on_final_response_body"),
            ("on_response_committed", "on_response_committed"),
            // Runs even where no chunk inspector can be attached.
            ("on_response_stream_selected", "on_response_stream_selected"),
            ("response_stream_inspector", "response_stream_inspector"),
            (
                "on_response_stream_terminated",
                "on_response_stream_terminated",
            ),
            ("log", "log"),
        ],
    },
];

/// Method names defined directly in the file's single `impl Plugin for`
/// block (four-space-indented `fn` / `async fn` items up to the closing `}`).
fn plugin_impl_method_names(plugin: &str, source: &str) -> BTreeSet<String> {
    let mut impl_starts = Vec::new();
    for marker in [
        "\nimpl Plugin for ",
        "\nimpl super::Plugin for ",
        "\nimpl crate::plugins::Plugin for ",
    ] {
        impl_starts.extend(source.match_indices(marker).map(|(idx, _)| idx + 1));
    }
    assert_eq!(
        impl_starts.len(),
        1,
        "{plugin} source must contain exactly one `impl Plugin for` block"
    );

    let mut methods = BTreeSet::new();
    for line in source[impl_starts[0]..].lines().skip(1) {
        if line == "}" {
            return methods;
        }
        let Some(rest) = line
            .strip_prefix("    fn ")
            .or_else(|| line.strip_prefix("    async fn "))
        else {
            continue;
        };
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        methods.insert(name);
    }
    panic!("{plugin} `impl Plugin for` block is not terminated by a column-zero `}}`");
}

#[test]
fn documented_active_phases_match_implemented_plugin_hooks() {
    let meta_by_name: BTreeMap<_, _> = BUILTIN_PLUGIN_PARITY_META
        .iter()
        .map(|m| (m.name, m))
        .collect();
    let doc_phases_by_name: BTreeMap<_, _> = parse_complete_order_table(EXECUTION_ORDER_DOC)
        .into_iter()
        .map(|row| (row.name, row.active_phases))
        .collect();

    for declaration in OPERATIONAL_PHASE_DECLARATIONS {
        let plugin = declaration.plugin;
        let meta = meta_by_name
            .get(plugin)
            .unwrap_or_else(|| panic!("{plugin} has no parity metadata"));
        let doc_phases = doc_phases_by_name
            .get(plugin)
            .unwrap_or_else(|| panic!("{plugin} has no complete-order row"));
        let meta_phases: BTreeSet<_> = meta.active_phases.split(',').map(str::trim).collect();
        let row_phases: BTreeSet<_> = doc_phases.split(',').map(str::trim).collect();
        assert_eq!(
            meta_phases, row_phases,
            "{plugin} documented phases drifted from parity metadata"
        );

        let implemented = plugin_impl_method_names(plugin, declaration.source);
        let mut covered_phases = BTreeSet::new();
        for (hook, phase) in declaration.hooks {
            assert!(
                LIFECYCLE_HOOKS.contains(hook),
                "{plugin} declaration lists {hook}, which is not a lifecycle hook"
            );
            assert!(
                implemented.contains(*hook),
                "{plugin} declares {hook} but its `impl Plugin` block does not override it"
            );
            assert!(
                meta_phases.contains(phase),
                "{plugin} overrides {hook} but its documented active phases omit {phase}"
            );
            covered_phases.insert(*phase);
        }

        for method in &implemented {
            if LIFECYCLE_HOOKS.contains(&method.as_str()) {
                assert!(
                    declaration
                        .hooks
                        .iter()
                        .any(|(hook, _)| *hook == method.as_str()),
                    "{plugin} overrides lifecycle hook {method} that its operational \
                     declaration (and documented active phases) do not list"
                );
            }
        }
        assert_eq!(
            meta_phases, covered_phases,
            "{plugin} documents active phases that no overridden hook implements"
        );
    }
}
