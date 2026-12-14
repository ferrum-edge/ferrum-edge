//! Helm example contract coverage for issue #7798.
//!
//! `examples/dp-values.yaml` hard-codes the CP gRPC URL for the CP example
//! installed as release `ferrum-cp` in namespace `ferrum`. Nothing said that
//! both parts must be edited for any other release or namespace, and a DP
//! dialing the wrong Service never receives config. The example now says so,
//! and the URL must keep matching the Service the CP example renders.

use std::path::PathBuf;

fn chart_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("charts/ferrum-gateway")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(chart_root().join(rel)).unwrap_or_else(|e| {
        panic!("failed to read charts/ferrum-gateway/{rel}: {e}");
    })
}

const EXAMPLE_URL: &str = "http://ferrum-cp-ferrum-gateway-grpc.ferrum.svc:50051";

#[test]
fn dp_example_explains_the_cp_release_and_namespace_in_the_url() {
    let dp = read("examples/dp-values.yaml")
        .lines()
        .map(|line| line.trim_start().trim_start_matches('#').trim())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        dp.contains(&format!("cpGrpcUrls: \"{EXAMPLE_URL}\"")),
        "dp-values.yaml must keep the documented example URL (update this test and \
         the README together if it changes)"
    );
    for needle in [
        "release `ferrum-cp` in namespace `ferrum`",
        "Form: http://<cp-release>-ferrum-gateway-grpc.<cp-namespace>.svc:50051",
        "EDIT BOTH PARTS",
        "it is just the release name when that already contains the chart name",
        "the CP's nameOverride",
        "truncated to 63 characters",
        "use http:// for plaintext CP gRPC and https:// when it has TLS",
    ] {
        assert!(
            dp.contains(needle),
            "dp-values.yaml must tell readers which parts of cpGrpcUrls to edit: {needle}"
        );
    }
    let readme = read("README.md")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        readme.contains(
            "embeds both the CP release name and its namespace: if you install the CP under \
             another release name or in another namespace, set `dp.cpGrpcUrls`"
        ),
        "README must explain the CP URL coupling of the DP example"
    );
    assert!(
        readme
            .contains("just `<cp-release>` when the release name already contains that chart name"),
        "README must explain the fullname collapse for release names containing the chart name"
    );
    for needle in [
        "`nameOverride`",
        "truncated to 63 characters",
        "print the Service host and port, not the scheme",
    ] {
        assert!(
            readme.contains(needle),
            "README must describe every input to the CP Service name and the NOTES output: {needle}"
        );
    }
}

/// The gRPC Service URL a DP must use for a CP rendered with these arguments,
/// or `None` when Helm cannot be spawned.
fn rendered_cp_grpc_url(release: &str, namespace: &str, sets: &[&str]) -> Option<String> {
    let helm = std::env::var("FERRUM_TRUSTED_HELM").unwrap_or_else(|_| "helm".to_string());
    let chart = chart_root();
    let mut cmd = std::process::Command::new(&helm);
    cmd.arg("template")
        .arg(release)
        .arg(&chart)
        .arg("--namespace")
        .arg(namespace)
        .arg("-f")
        .arg(chart.join("examples").join("cp-values.yaml"))
        .arg("--show-only")
        .arg("templates/service-cp-grpc.yaml");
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
    assert!(
        output.status.success(),
        "the CP example must render: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let service = String::from_utf8_lossy(&output.stdout).into_owned();
    let field = |key: &str| -> String {
        service
            .lines()
            .find_map(|line| line.strip_prefix(&format!("  {key}: ")))
            .unwrap_or_else(|| panic!("CP gRPC Service must carry metadata.{key}"))
            .trim()
            .to_string()
    };
    let port = service
        .lines()
        .find_map(|line| line.trim().strip_prefix("port: "))
        .expect("CP gRPC Service port")
        .trim()
        .to_string();
    Some(format!(
        "http://{}.{}.svc:{port}",
        field("name"),
        field("namespace")
    ))
}

#[test]
fn documented_fullname_rules_match_the_rendered_cp_service() {
    // The fullname shapes the example comment and README describe.
    for (release, namespace, sets, expected) in [
        (
            "edge-cp",
            "staging",
            &[][..],
            "http://edge-cp-ferrum-gateway-grpc.staging.svc:50051",
        ),
        (
            "ferrum-gateway-cp",
            "staging",
            &[][..],
            "http://ferrum-gateway-cp-grpc.staging.svc:50051",
        ),
        (
            "edge-cp",
            "staging",
            &["fullnameOverride=central-cp"][..],
            "http://central-cp-grpc.staging.svc:50051",
        ),
        (
            "edge-cp",
            "staging",
            &["nameOverride=gw"][..],
            "http://edge-cp-gw-grpc.staging.svc:50051",
        ),
        (
            "edge-cp-gw-blue",
            "staging",
            &["nameOverride=gw"][..],
            "http://edge-cp-gw-blue-grpc.staging.svc:50051",
        ),
    ] {
        let Some(url) = rendered_cp_grpc_url(release, namespace, sets) else {
            return;
        };
        assert_eq!(url, expected, "release {release:?} {sets:?}");
    }
}

#[test]
fn dp_example_url_targets_the_service_the_cp_example_renders() {
    // Render the CP example the way its header and the README install it and
    // compare the gRPC Service it creates with the DP example's URL. Runs when
    // a Helm binary is available (`FERRUM_TRUSTED_HELM`, else `helm` on PATH).
    if let Some(url) = rendered_cp_grpc_url("ferrum-cp", "ferrum", &[]) {
        assert_eq!(
            url, EXAMPLE_URL,
            "dp-values.yaml cpGrpcUrls must name the Service the CP example renders"
        );
    }
}
