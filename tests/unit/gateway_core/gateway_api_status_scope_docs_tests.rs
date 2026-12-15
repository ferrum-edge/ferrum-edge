//! Status emission scope parity for issue #7794.
//!
//! `CONFORMANCE.md` calls the "Status emission scope" table in
//! `docs/gateway_api_conformance.md` canonical. The table once listed
//! HTTPRoute / GRPCRoute and TLSRoute / TCPRoute parent status but omitted
//! UDPRoute, which the controller writes through the same `route_status` path.
//! Every route kind the controller patches must appear in a parent-status row.

use std::path::PathBuf;

fn read(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {rel}: {e}"))
}

/// Route kinds from `route_status_kind` in `src/k8s_controller/status.rs`.
fn controller_route_status_kinds() -> Vec<String> {
    let source = read("src/k8s_controller/status.rs");
    let body = source
        .split("fn route_status_kind(kind: &str) -> bool {")
        .nth(1)
        .expect("src/k8s_controller/status.rs must define route_status_kind");
    let body = &body[..body.find("\n}\n").expect("route_status_kind body ends")];
    let kinds: Vec<String> = body
        .split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect();
    assert!(
        kinds.iter().any(|kind| kind == "HTTPRoute"),
        "route_status_kind parsing found no kinds: {body}"
    );
    kinds
}

/// Rows of the "Status emission scope" table whose surface is route parent status.
fn parent_status_rows() -> Vec<String> {
    let doc = read("docs/gateway_api_conformance.md");
    let section = doc
        .split("\n## Status emission scope\n")
        .nth(1)
        .expect("docs/gateway_api_conformance.md must keep the Status emission scope section");
    let section = section.split("\n## ").next().unwrap_or(section);
    section
        .lines()
        .filter(|line| line.starts_with('|'))
        .filter_map(|line| line.split('|').nth(1).map(str::trim).map(str::to_owned))
        .filter(|surface| surface.contains("parent status"))
        .collect()
}

#[test]
fn status_scope_table_lists_every_route_kind_the_controller_patches() {
    let rows = parent_status_rows();
    assert!(
        !rows.is_empty(),
        "the Status emission scope table must keep its route parent-status rows"
    );
    for kind in controller_route_status_kinds() {
        assert!(
            rows.iter().any(|surface| surface
                .split(" / ")
                .any(|part| part.split_whitespace().next() == Some(kind.as_str()))),
            "the Status emission scope table must list {kind} parent status \
             (route_status_kind patches it): {rows:?}"
        );
    }
}

#[test]
fn status_scope_table_names_the_udp_route_condition() {
    let doc = read("docs/gateway_api_conformance.md");
    let row = doc
        .lines()
        .find(|line| line.starts_with("| TLSRoute / TCPRoute / UDPRoute parent status |"))
        .expect("the L4 parent-status row must name UDPRoute");
    assert!(
        row.contains("`UDPAmplificationProtection`"),
        "the UDPRoute row must name its UDP-specific condition: {row}"
    );
    let status = read("src/k8s_controller/status.rs");
    assert!(
        status.contains("\"UDPAmplificationProtection\","),
        "the controller no longer writes UDPAmplificationProtection; update the table"
    );
}
