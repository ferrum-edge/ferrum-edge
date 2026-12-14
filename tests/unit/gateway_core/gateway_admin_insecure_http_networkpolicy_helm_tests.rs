//! Static Helm/chart contract coverage for issue #7801.
//!
//! In `database`/`cp` mode the `ferrum-gateway` chart refuses a non-loopback
//! plaintext admin bind unless something protects it. `admin.allowInsecureHttp`
//! used to count as protection on its own, so the chart rendered a writable
//! plaintext admin listener reachable from every pod in the cluster, although
//! the README, values comments and the render error all present the opt-in as
//! paired with a NetworkPolicy. The opt-in now protects only together with
//! `networkPolicy.enabled=true` or the explicit `admin.externalNetworkPolicy`
//! acknowledgement. Hosted CI renders the chart with `helm`; these tests pin
//! the chart source without a local `helm` binary.

use std::path::PathBuf;

fn chart_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("charts/ferrum-gateway")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(chart_root().join(rel)).unwrap_or_else(|e| {
        panic!("failed to read charts/ferrum-gateway/{rel}: {e}");
    })
}

/// The admin bind safety block of `ferrum-gateway.validate`, from its comment
/// header to the probe-source check that follows it.
fn admin_bind_safety_block(helpers: &str) -> &str {
    let start = helpers
        .find("Admin bind safety.")
        .expect("_helpers.tpl must keep the admin bind safety block");
    let rest = &helpers[start..];
    let end = rest
        .find("The admin accept loop applies allowedCidrs to in-pod probes")
        .expect("admin bind safety block must precede the probe-source check");
    &rest[..end]
}

#[test]
fn insecure_admin_http_alone_is_not_protection() {
    let helpers = read("templates/_helpers.tpl");
    let block = admin_bind_safety_block(&helpers);
    assert!(
        !block.contains("or $hasEffectiveAllowlist $admin.allowInsecureHttp"),
        "admin.allowInsecureHttp must not count as protection on its own (issue #7801)"
    );
    assert!(
        block.contains(
            "$insecureIsolated := or $networkPolicy.enabled $admin.externalNetworkPolicy"
        ),
        "the insecure opt-in must require the chart NetworkPolicy or the explicit \
         admin.externalNetworkPolicy acknowledgement"
    );
    assert!(
        block.contains(
            "$hasProtection := or $hasEffectiveAllowlist (and $admin.allowInsecureHttp $insecureIsolated)"
        ),
        "protection must be an effective allowlist, or allowInsecureHttp AND a NetworkPolicy"
    );
}

#[test]
fn insecure_admin_http_without_networkpolicy_has_a_dedicated_error() {
    let helpers = read("templates/_helpers.tpl");
    let block = admin_bind_safety_block(&helpers);
    let dedicated = block
        .find("{{- if $admin.allowInsecureHttp -}}")
        .expect("a dedicated failure branch for allowInsecureHttp without a NetworkPolicy");
    let generic = block
        .find("hard-fails on a non-loopback plaintext admin bind")
        .expect("generic plaintext-bind failure");
    assert!(
        dedicated < generic,
        "the allowInsecureHttp-specific error must be reported before the generic one"
    );
    let message = &block[dedicated..generic];
    for needle in [
        "admin.allowInsecureHttp=true needs a NetworkPolicy",
        "networkPolicy.enabled=true",
        "admin.externalNetworkPolicy=true",
    ] {
        assert!(
            message.contains(needle),
            "allowInsecureHttp render error must mention {needle}"
        );
    }
}

#[test]
fn values_and_schema_expose_external_networkpolicy_acknowledgement() {
    let values = read("values.yaml");
    assert!(
        values.contains("\n  externalNetworkPolicy: false\n"),
        "values.yaml must default admin.externalNetworkPolicy to false"
    );
    assert!(
        !values.contains("always pair with networkPolicy.enabled=true)"),
        "values.yaml must say allowInsecureHttp alone fails render, not only advise pairing"
    );
    let schema = read("values.schema.json");
    let admin = schema
        .split("\"admin\":")
        .nth(1)
        .and_then(|rest| rest.split("\"grpc\":").next())
        .expect("values.schema.json must declare admin before grpc");
    let field = admin
        .split("\"externalNetworkPolicy\":")
        .nth(1)
        .expect("values.schema.json must declare admin.externalNetworkPolicy");
    assert!(
        field.trim_start().starts_with("{\n          \"type\": \"boolean\""),
        "admin.externalNetworkPolicy must be a boolean"
    );
}

#[test]
fn readme_documents_that_insecure_admin_http_alone_fails_render() {
    let readme = read("README.md");
    assert!(
        readme.contains("`admin.allowInsecureHttp=true` alone fails render"),
        "README must state the render refusal"
    );
    assert!(
        readme.contains("`admin.externalNetworkPolicy=true`"),
        "README must document the external NetworkPolicy acknowledgement"
    );
}
