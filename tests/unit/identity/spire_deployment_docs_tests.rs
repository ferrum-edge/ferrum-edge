//! `docs/spire_deployment.md` against the upstream SPIRE chart (issue #7816).
//!
//! The guide's examples were written against an older chart: snake_case server
//! keys the `spiffe/spire` chart ignores, no `caSubject` (required by
//! `recommendations.enabled`), an agent socket moved without the CSI driver,
//! and `ClusterSPIFFEID`s with an `x509SVIDTTL` field the CRD rejects and no
//! `className` for the controller manager. These checks pin the corrected
//! shape. The CRD field list is from `spiffe/spire-crds` 0.6.1, the version the
//! guide pins.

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

/// The value of `key:` on a line, trailing comment and quotes removed.
fn value_of<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line.trim_start().strip_prefix(key)?.strip_prefix(':')?;
    let value = rest.split(" #").next().unwrap_or(rest).trim();
    Some(value.trim_matches('"'))
}

/// The value of `key` inside the top-level `section:` of a values block.
fn section_value<'a>(block: &'a str, section: &str, key: &str) -> Option<&'a str> {
    let mut inside = false;
    for line in block.lines() {
        if !line.starts_with(' ') && !line.is_empty() {
            inside = line.trim_end() == format!("{section}:");
            continue;
        }
        if inside && let Some(value) = value_of(line, key) {
            return Some(value);
        }
    }
    None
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
        "ca_key_type:",
        "ca_ttl:",
        "default_x509_svid_ttl:",
        "default_jwt_svid_ttl:",
    ] {
        assert!(
            !values.contains(ignored),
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
            section_value(values, "spire-server", key).is_some(),
            "spire-server values must set the chart key `{key}`"
        );
    }
    for key in ["country", "organization", "commonName"] {
        assert!(
            values.contains(&format!("    {key}:")),
            "recommendations.enabled requires spire-server.caSubject.{key}"
        );
    }
    assert!(
        doc.contains("--version 0.31.1") && doc.contains("--version 0.6.1"),
        "the guide must pin the chart and CRD versions its examples were written for"
    );
}

#[test]
fn agent_and_csi_driver_share_ferrums_default_socket() {
    let doc = read("docs/spire_deployment.md");
    let values = chart_values_block(&doc);
    let agent = section_value(values, "spire-agent", "socketPath")
        .expect("the example sets spire-agent.socketPath");
    let csi = section_value(values, "spiffe-csi-driver", "agentSocketPath").expect(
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
    let class = section_value(chart_values_block(&doc), "spire-server", "className")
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
        let spec = entry
            .split("\nspec:\n")
            .nth(1)
            .expect("a ClusterSPIFFEID example has a spec");
        let fields: Vec<&str> = spec
            .lines()
            .filter(|line| line.starts_with("  ") && !line.starts_with("   "))
            .filter_map(|line| line.trim_start().split(':').next())
            .filter(|field| !field.starts_with('-') && !field.starts_with('#'))
            .collect();
        for field in &fields {
            assert!(
                CLUSTER_SPIFFE_ID_SPEC_FIELDS.contains(field),
                "ClusterSPIFFEID has no spec.{field} in spire-crds 0.6.1: {entry}"
            );
        }
        let entry_class = spec
            .lines()
            .find_map(|line| value_of(line, "className"))
            .unwrap_or_else(|| {
                panic!(
                    "the controller manager ignores a ClusterSPIFFEID without className: {entry}"
                )
            });
        assert_eq!(
            entry_class, class,
            "ClusterSPIFFEID className must match controllerManager.className"
        );
    }
    assert!(
        !read("docs/configuration.md").contains("`x509SVIDTTL` / `-ttl`"),
        "docs/configuration.md must not name x509SVIDTTL as the ClusterSPIFFEID TTL field"
    );
}
