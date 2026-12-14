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
        field
            .trim_start()
            .starts_with("{\n          \"type\": \"boolean\""),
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

// ---------------------------------------------------------------------------
// Render coverage. The source pins above cannot see a regression that moves the
// predicate out of the database/cp guard, so these cases run the real chart
// through `helm template` whenever a Helm binary is available
// (`FERRUM_TRUSTED_HELM`, else `helm` on PATH). Without one they skip with a
// message instead of failing: the unit-test runners are not guaranteed to ship
// Helm, and the hosted Helm Chart job still renders the chart end-to-end.
// ---------------------------------------------------------------------------

enum Render {
    Rendered(String),
    Refused(String),
}

fn helm_template(values_file: &str, sets: &[&str]) -> Option<Render> {
    let helm = std::env::var("FERRUM_TRUSTED_HELM").unwrap_or_else(|_| "helm".to_string());
    let chart = chart_root();
    let mut cmd = std::process::Command::new(&helm);
    cmd.arg("template")
        .arg("ferrum")
        .arg(&chart)
        .arg("--namespace")
        .arg("ferrum")
        .arg("-f")
        .arg(chart.join("examples").join(values_file));
    for set in sets {
        cmd.arg("--set").arg(set);
    }
    let output = match cmd.output() {
        Ok(output) => output,
        Err(e) => {
            eprintln!("skipping helm render check: cannot run {helm:?}: {e}");
            return None;
        }
    };
    if output.status.success() {
        Some(Render::Rendered(
            String::from_utf8_lossy(&output.stdout).into_owned(),
        ))
    } else {
        Some(Render::Refused(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ))
    }
}

const NON_LOOPBACK_INSECURE: [&str; 2] =
    ["admin.bindAddress=0.0.0.0", "admin.allowInsecureHttp=true"];

#[test]
fn helm_refuses_insecure_admin_http_without_networkpolicy_in_database_and_cp() {
    for values in ["database-values.yaml", "cp-values.yaml"] {
        match helm_template(values, &NON_LOOPBACK_INSECURE) {
            None => return,
            Some(Render::Rendered(_)) => panic!(
                "{values}: a non-loopback plaintext admin bind with only \
                 admin.allowInsecureHttp=true must fail render (issue #7801)"
            ),
            Some(Render::Refused(stderr)) => assert!(
                stderr.contains("admin.allowInsecureHttp=true needs a NetworkPolicy"),
                "{values}: unexpected render error: {stderr}"
            ),
        }
    }
}

#[test]
fn helm_renders_insecure_admin_http_with_a_networkpolicy_in_database_and_cp() {
    for values in ["database-values.yaml", "cp-values.yaml"] {
        for isolation in [
            "networkPolicy.enabled=true",
            "admin.externalNetworkPolicy=true",
        ] {
            let mut sets = NON_LOOPBACK_INSECURE.to_vec();
            sets.push(isolation);
            match helm_template(values, &sets) {
                None => return,
                Some(Render::Refused(stderr)) => {
                    panic!("{values} with {isolation} must render: {stderr}")
                }
                Some(Render::Rendered(manifest)) => {
                    assert!(
                        manifest.contains("name: FERRUM_ALLOW_INSECURE_ADMIN_HTTP"),
                        "{values} with {isolation} must still pass the opt-in to the binary"
                    );
                    assert_eq!(
                        manifest.contains("kind: NetworkPolicy"),
                        isolation.starts_with("networkPolicy."),
                        "{values} with {isolation}: the chart NetworkPolicy renders only \
                         when networkPolicy.enabled=true"
                    );
                }
            }
        }
    }
}

#[test]
fn helm_keeps_file_mode_insecure_admin_http_unchanged() {
    // file mode has a read-only admin API and the binary does not refuse a
    // plaintext non-loopback bind there, so the chart must not either.
    match helm_template("file-values.yaml", &NON_LOOPBACK_INSECURE) {
        None => {}
        Some(Render::Rendered(_)) => {}
        Some(Render::Refused(stderr)) => panic!("file mode must render: {stderr}"),
    }
}
