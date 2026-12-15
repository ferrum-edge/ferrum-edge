//! Least-privilege RBAC guidance for `k8s://` TLS sources (issue #7796).
//!
//! `docs/k8s_cert_manager.md` once documented a "minimum" Role granting
//! `get`/`list`/`watch` on every Secret in the namespace. The source only
//! needs the Secrets it names: it reads them with a named GET and watches them
//! with a `metadata.name` field selector, both of which Kubernetes authorizes
//! against `resourceNames`. The documented example must stay restricted.

use std::path::PathBuf;

fn read(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {rel}: {e}"))
}

/// The YAML block that follows the "Minimum RBAC" paragraph.
fn minimum_rbac_block(doc: &str) -> &str {
    let after = doc
        .split("Minimum RBAC for the gateway service account")
        .nth(1)
        .expect("docs/k8s_cert_manager.md must keep its Minimum RBAC example");
    let start = after
        .find("```yaml\n")
        .expect("the RBAC example is a yaml block")
        + 8;
    let block = &after[start..];
    &block[..block.find("\n```").expect("the RBAC yaml block is closed")]
}

#[test]
fn minimum_rbac_example_names_the_referenced_secret() {
    let doc = read("docs/k8s_cert_manager.md");
    // The example source at the top of the page, `k8s://edge/edge-tls#tls.crt`.
    let source = doc
        .split("\"k8s://")
        .nth(1)
        .and_then(|rest| rest.split('#').next())
        .expect("the page must open with a k8s:// source example");
    let (namespace, secret) = source
        .split_once('/')
        .expect("a k8s:// source is <namespace>/<secret>");
    let block = minimum_rbac_block(&doc);
    let role = block
        .split("\n---\n")
        .find(|document| document.lines().any(|line| line == "kind: Role"))
        .expect("the RBAC example declares a Role");
    assert!(
        role.contains(&format!("namespace: {namespace}\n")),
        "the Role must live in the source Secret's namespace `{namespace}`: {role}"
    );
    let resource_names = role
        .lines()
        .find(|line| line.trim_start().starts_with("resourceNames:"))
        .unwrap_or_else(|| {
            panic!("the minimum Role must restrict Secrets with resourceNames: {role}")
        });
    assert!(
        resource_names.contains(&format!("\"{secret}\"")),
        "resourceNames must name the example Secret `{secret}`: {resource_names}"
    );
    assert!(
        role.contains("verbs: [\"get\", \"list\", \"watch\"]"),
        "the watch path needs list/watch alongside get: {role}"
    );
}

#[test]
fn source_reads_stay_authorizable_by_resource_names() {
    // `resourceNames` covers a named GET and a list/watch carrying a
    // `metadata.name` field selector. If either access changes shape, the
    // documented Role stops being sufficient.
    let loader = read("src/tls/source/mod.rs");
    let fetch = loader
        .split("fn resolve_k8s_secret_reference_blocking(")
        .nth(1)
        .expect("the k8s:// Secret fetch exists");
    let fetch = &fetch[..fetch.find("\n}\n").expect("fetch body ends")];
    assert!(
        fetch.contains("secrets.get(&name)"),
        "the k8s:// source must read its Secret with a named GET"
    );
    let subscription = read("src/tls/source/subscription.rs");
    assert!(
        subscription.contains("format!(\"metadata.name={}\", target.name)")
            && subscription.contains(".fields(&field_selector)"),
        "the k8s:// Secret watch must keep its metadata.name field selector"
    );
}
