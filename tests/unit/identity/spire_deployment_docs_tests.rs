//! `docs/spire_deployment.md` against the upstream SPIRE chart (issue #7816).
//!
//! The guide's examples were written against an older chart: snake_case server
//! keys the `spiffe/spire` chart ignores, no `caSubject` (required by
//! `recommendations.enabled`), an agent socket moved without the CSI driver,
//! and `ClusterSPIFFEID`s with an `x509SVIDTTL` field the CRD rejects and no
//! `className` for the controller manager. These checks pin the corrected
//! shape by YAML path, so a key at the wrong nesting level fails too. The CRD
//! field list is from `spiffe/spire-crds` 0.6.1, the version the guide pins.

use std::path::PathBuf;

/// `ClusterSPIFFEID.spec` properties in `spiffe/spire-crds` 0.6.1.
const CLUSTER_SPIFFE_ID_SPEC_FIELDS: &[&str] = &[
    "admin",
    "autoPopulateDNSNames",
    "className",
    "dnsNameTemplates",
    "downstream",
    "fallback",
    "federatesWith",
    "hint",
    "jwtTtl",
    "namespaceSelector",
    "podSelector",
    "spiffeIDTemplate",
    "ttl",
    "workloadSelectorTemplates",
];

fn read(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {rel}: {e}"))
}

fn yaml_blocks(doc: &str) -> Vec<&str> {
    doc.split("```yaml\n")
        .skip(1)
        .map(|rest| &rest[..rest.find("```").expect("yaml block is closed")])
        .collect()
}

/// Every mapping key in a block-style YAML snippet with its full key path and
/// scalar value (trailing comment and quotes removed; empty for a parent key).
/// List items (`- ...`) are skipped, so paths stay mapping-only.
fn yaml_paths(block: &str) -> Vec<(Vec<String>, String)> {
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut out = Vec::new();
    for line in block.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('-') {
            continue;
        }
        let Some((key, rest)) = trimmed.split_once(':') else {
            continue;
        };
        let indent = line.len() - trimmed.len();
        while stack.last().is_some_and(|(depth, _)| *depth >= indent) {
            stack.pop();
        }
        stack.push((indent, key.trim().to_string()));
        let value = rest.split(" #").next().unwrap_or(rest).trim();
        out.push((
            stack.iter().map(|(_, key)| key.clone()).collect(),
            value.trim_matches('"').to_string(),
        ));
    }
    out
}

fn value_at(block: &str, path: &[&str]) -> Option<String> {
    yaml_paths(block)
        .into_iter()
        .find(|(keys, _)| keys.iter().map(String::as_str).eq(path.iter().copied()))
        .map(|(_, value)| value)
}

fn chart_values_block(doc: &str) -> &str {
    yaml_blocks(doc)
        .into_iter()
        .find(|block| block.contains("spire-server:") && block.contains("global:"))
        .expect("the guide must keep its spiffe/spire values example")
}

fn ferrum_default_agent_socket() -> String {
    let env = read("src/config/env_config.rs");
    let rest = env
        .split("\"FERRUM_MESH_SPIRE_AGENT_SOCKET\" => \"")
        .nth(1)
        .expect("FERRUM_MESH_SPIRE_AGENT_SOCKET default");
    rest[..rest.find('"').expect("default ends")].to_string()
}

#[test]
fn spire_chart_values_use_keys_the_chart_reads() {
    let doc = read("docs/spire_deployment.md");
    let values = chart_values_block(&doc);
    for ignored in [
        "ca_key_type",
        "ca_ttl",
        "default_x509_svid_ttl",
        "default_jwt_svid_ttl",
    ] {
        assert!(
            value_at(values, &["spire-server", ignored]).is_none(),
            "the spiffe/spire chart ignores snake_case `{ignored}`"
        );
    }
    for key in [
        "caKeyType",
        "caTTL",
        "defaultX509SvidTTL",
        "defaultJwtSvidTTL",
    ] {
        assert!(
            value_at(values, &["spire-server", key]).is_some_and(|v| !v.is_empty()),
            "spire-server values must set the chart key `{key}`"
        );
    }
    assert_eq!(
        value_at(values, &["global", "spire", "recommendations", "enabled"]).as_deref(),
        Some("true")
    );
    for key in ["country", "organization", "commonName"] {
        assert!(
            value_at(values, &["spire-server", "caSubject", key]).is_some_and(|v| !v.is_empty()),
            "recommendations.enabled requires spire-server.caSubject.{key}"
        );
    }
    assert_eq!(
        value_at(values, &["global", "spire", "namespaces", "create"]).as_deref(),
        Some("true"),
        "the chart places workloads in spire-server/spire-system and must create them"
    );
    assert!(
        doc.contains("--version 0.31.1") && doc.contains("--version 0.6.1"),
        "the guide must pin the chart and CRD versions its examples were written for"
    );
    assert!(
        !doc.contains("-n spire-server --create-namespace")
            && !doc.contains("-n spire-server -f values.yaml"),
        "the release namespace must not be one the chart creates itself"
    );
    assert!(
        !doc.contains("kubectl exec -n spire-system spire-server-0"),
        "with recommendations the server pod runs in the spire-server namespace"
    );
}

#[test]
fn agent_and_csi_driver_share_ferrums_default_socket() {
    let doc = read("docs/spire_deployment.md");
    let values = chart_values_block(&doc);
    let agent = value_at(values, &["spire-agent", "socketPath"])
        .expect("the example sets spire-agent.socketPath");
    let csi = value_at(values, &["spiffe-csi-driver", "agentSocketPath"]).expect(
        "moving the agent socket requires moving spiffe-csi-driver.agentSocketPath with it",
    );
    assert_eq!(
        agent, csi,
        "the agent and the CSI driver must use one socket path"
    );
    assert_eq!(
        agent,
        ferrum_default_agent_socket(),
        "the example socket must be Ferrum's FERRUM_MESH_SPIRE_AGENT_SOCKET default"
    );
}

#[test]
fn cluster_spiffe_id_examples_match_the_crd_and_controller_class() {
    let doc = read("docs/spire_deployment.md");
    let class = value_at(
        chart_values_block(&doc),
        &["spire-server", "controllerManager", "className"],
    )
    .expect("the example sets spire-server.controllerManager.className");
    let entries: Vec<&str> = yaml_blocks(&doc)
        .into_iter()
        .filter(|block| block.contains("kind: ClusterSPIFFEID"))
        .collect();
    assert!(
        !entries.is_empty(),
        "the guide must keep its ClusterSPIFFEID examples"
    );
    for entry in entries {
        let spec_fields: Vec<String> = yaml_paths(entry)
            .into_iter()
            .filter(|(keys, _)| keys.len() == 2 && keys[0] == "spec")
            .map(|(keys, _)| keys[1].clone())
            .collect();
        assert!(!spec_fields.is_empty(), "no spec fields parsed: {entry}");
        for field in &spec_fields {
            assert!(
                CLUSTER_SPIFFE_ID_SPEC_FIELDS.contains(&field.as_str()),
                "ClusterSPIFFEID has no spec.{field} in spire-crds 0.6.1: {entry}"
            );
        }
        assert_eq!(
            value_at(entry, &["spec", "className"]).as_deref(),
            Some(class.as_str()),
            "ClusterSPIFFEID spec.className must match controllerManager.className: {entry}"
        );
    }
    let normalized = doc.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        !normalized.contains("the pods never receive an SVID"),
        "the chart's default fallback ClusterSPIFFEID still issues an SVID"
    );
    assert!(
        normalized.contains(
            "`spire-server.controllerManager.identities.clusterSPIFFEIDs.default.enabled: false`"
        ),
        "the guide must name the chart's default fallback entry and how to disable it"
    );
    assert!(
        normalized.contains("`spire-server.controllerManager.ignoreNamespaces` defaults to"),
        "the guide must say the controller manager ignores some namespaces outright"
    );
    let configuration = read("docs/configuration.md");
    assert!(
        !configuration.contains("`x509SVIDTTL` / `-ttl`"),
        "docs/configuration.md must not name x509SVIDTTL as the ClusterSPIFFEID TTL field"
    );
    // SPIRE 1.16 (spiffe/spire chart 0.31.1) `entry create` has `-x509SVIDTTL` /
    // `-jwtSVIDTTL` and no `-ttl` flag.
    for (path, text) in [
        ("docs/spire_deployment.md", doc.as_str()),
        ("docs/configuration.md", configuration.as_str()),
    ] {
        assert!(
            !text.contains("entry create -ttl")
                && !text
                    .lines()
                    .any(|line| line.trim_start().starts_with("-ttl ")),
            "{path}: SPIRE 1.16 `entry create` has no `-ttl` flag"
        );
    }
    assert!(
        doc.contains("    -x509SVIDTTL 3600")
            && configuration.contains("`entry create -x509SVIDTTL`"),
        "the CLI registration example must use -x509SVIDTTL"
    );
}
