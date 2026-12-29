//! Helm/chart contract coverage for issue #7803.
//!
//! `ferrum-gateway` appended every `streamPorts[]` entry to the container's
//! ports without checking the chart's own ports. A Gateway listener declared on
//! 9443 (or 9000, 8443, 8000) rendered a duplicate `containerPort`; `helm
//! template` succeeded and the install failed later at the API server with an
//! error that does not mention `streamPorts`. The chart now refuses such an
//! entry at render, along with repeated `(containerPort, protocol)` pairs and
//! repeated or built-in port names. The chart's NetworkPolicy opens every
//! declared stream port, whether or not the proxy Service publishes it.

use std::path::PathBuf;

fn chart_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("charts/ferrum-gateway")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(chart_root().join(rel)).unwrap_or_else(|e| {
        panic!("failed to read charts/ferrum-gateway/{rel}: {e}");
    })
}

fn define_block<'a>(helpers: &'a str, name: &str) -> &'a str {
    let header = format!("{{{{- define \"{name}\" -}}}}");
    let start = helpers
        .find(&header)
        .unwrap_or_else(|| panic!("_helpers.tpl must define {name}"));
    let rest = &helpers[start..];
    let end = rest[header.len()..]
        .find("{{- define \"")
        .map(|idx| idx + header.len())
        .unwrap_or(rest.len());
    &rest[..end]
}

#[test]
fn validate_runs_the_stream_port_collision_check() {
    let helpers = read("templates/_helpers.tpl");
    let validate = define_block(&helpers, "ferrum-gateway.validate");
    assert!(
        define_block(&helpers, "ferrum-gateway.validateStreamPorts")
            .contains("regexMatch \"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$\" $name"),
        "names must be validated as Kubernetes port names: the Deployment renders them \
         unquoted, so a padded or quoted name would otherwise change under YAML"
    );
    assert!(
        validate.contains("{{- include \"ferrum-gateway.validateStreamPorts\" . -}}"),
        "ferrum-gateway.validate must run validateStreamPorts (issue #7803)"
    );
    let deployment = read("templates/deployment.yaml");
    assert!(
        deployment.starts_with("{{- include \"ferrum-gateway.validate\" . -}}"),
        "the Deployment must run ferrum-gateway.validate before rendering ports"
    );
}

#[test]
fn stream_port_check_covers_every_builtin_port_and_name() {
    let helpers = read("templates/_helpers.tpl");
    let block = define_block(&helpers, "ferrum-gateway.validateStreamPorts");
    // Every built-in listener port the binary reserves, with the binary's
    // default when the value is omitted, and the CP gRPC port in cp mode.
    for needle in [
        "list \"proxyHttp\" \"proxyHttps\" \"adminHttp\" \"adminHttps\"",
        "dict \"proxyHttp\" \"8000\" \"proxyHttps\" \"8443\" \"adminHttp\" \"9000\" \"adminHttps\" \"9443\"",
        "include \"ferrum-gateway.cpGrpcPort\"",
        "\"ports.cpGrpc\"",
        // The QUIC hand-add exception is limited to UDP on the HTTPS port.
        "$quicPort := and (eq $protocol \"UDP\") (eq $port (get $effective \"proxyHttps\"))",
    ] {
        assert!(
            block.contains(needle),
            "validateStreamPorts must contain {needle}"
        );
    }
    let deployment = read("templates/deployment.yaml");
    for name in [
        "proxy-http",
        "proxy-https",
        "proxy-h3-udp",
        "admin-http",
        "admin-https",
        "grpc",
    ] {
        assert!(
            deployment.contains(&format!("- name: {name}\n")),
            "deployment.yaml no longer renders container port {name}; update this test"
        );
        assert!(
            block.contains(&format!("\"{name}\"")),
            "validateStreamPorts must know the built-in container port {name}"
        );
    }
    for message in [
        "streamPorts[%d].containerPort=%s collides with %s",
        "streamPorts[%d] declares %s/UDP, which the chart already renders as the proxy-h3-udp",
        "streamPorts[%d] repeats containerPort %s/%s",
        "streamPorts[%d].name=%q is the name of a container port the chart already renders",
        "streamPorts[%d].name=%q is already used by streamPorts[%s]",
    ] {
        assert!(
            block.contains(message),
            "validateStreamPorts must report {message:?}"
        );
    }
}

#[test]
fn values_and_readme_document_the_collision_rule() {
    let values = read("values.yaml");
    assert!(
        values.contains("# Each containerPort must differ from the chart's own ports"),
        "values.yaml must document that streamPorts cannot reuse built-in ports"
    );
    let readme = read("README.md")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        readme.contains("The chart fails render on a collision and names the entry"),
        "README must document the streamPorts render refusal"
    );
}

// ---------------------------------------------------------------------------
// Render coverage through `helm template` whenever a Helm binary is available
// (`FERRUM_TRUSTED_HELM`, else `helm` on PATH). Without one these skip with a
// message: the unit-test runners are not guaranteed to ship Helm.
// ---------------------------------------------------------------------------

const DP_VALUES: &str = "mode: dp
dp: {cpGrpcUrls: \"http://cp.example.svc:50051\"}
grpc: {jwtSecret: {existingSecret: {name: creds, key: cp-dp-grpc-jwt-secret}}, allowPlaintext: true}
admin: {jwtSecret: {existingSecret: {name: creds, key: admin-jwt-secret}}}
";

/// `Some(Ok(manifest))`, `Some(Err(stderr))`, or `None` when Helm is absent.
fn helm_template(extra_values: &str) -> Option<Result<String, String>> {
    helm_template_with(extra_values, &[])
}

fn helm_template_with(extra_values: &str, set_strings: &[&str]) -> Option<Result<String, String>> {
    let helm = std::env::var("FERRUM_TRUSTED_HELM").unwrap_or_else(|_| "helm".to_string());
    let dir = tempfile::tempdir().expect("tempdir");
    let values = dir.path().join("values.yaml");
    std::fs::write(&values, format!("{DP_VALUES}{extra_values}")).expect("write values");
    let mut cmd = std::process::Command::new(&helm);
    cmd.arg("template")
        .arg("sp")
        .arg(chart_root())
        .arg("--namespace")
        .arg("ferrum")
        .arg("-f")
        .arg(&values);
    for set in set_strings {
        cmd.arg("--set-string").arg(set);
    }
    let output = match cmd.output() {
        Ok(output) => output,
        Err(e) => {
            eprintln!("skipping helm render check: cannot run {helm:?}: {e}");
            return None;
        }
    };
    if output.status.success() {
        Some(Ok(String::from_utf8_lossy(&output.stdout).into_owned()))
    } else {
        Some(Err(String::from_utf8_lossy(&output.stderr).into_owned()))
    }
}

#[test]
fn helm_refuses_stream_ports_on_builtin_ports() {
    for (port, protocol, owner) in [
        (9443, "TCP", "ports.adminHttps"),
        (9000, "UDP", "ports.adminHttp"),
        (8443, "TCP", "ports.proxyHttps"),
        (8000, "TCP", "ports.proxyHttp"),
    ] {
        let values = format!(
            "streamPorts:\n  - {{name: gw-listener, containerPort: {port}, protocol: {protocol}, service: true}}\n"
        );
        match helm_template(&values) {
            None => return,
            Some(Ok(_)) => panic!("streamPorts on {port}/{protocol} must fail render"),
            Some(Err(stderr)) => assert!(
                stderr.contains(&format!(
                    "streamPorts[0].containerPort={port} collides with {owner}"
                )),
                "{port}/{protocol}: unexpected render error: {stderr}"
            ),
        }
    }
}

#[test]
fn helm_refuses_repeated_stream_ports_and_names() {
    let cases = [
        (
            "streamPorts:\n  - {name: a, containerPort: 15432}\n  - {name: b, containerPort: 15432}\n",
            "streamPorts[1] repeats containerPort 15432/TCP",
        ),
        (
            "streamPorts:\n  - {name: a, containerPort: 15432}\n  - {name: a, containerPort: 15433}\n",
            "streamPorts[1].name=\"a\" is already used by streamPorts[0]",
        ),
        (
            "streamPorts:\n  - {name: admin-https, containerPort: 15432}\n",
            "streamPorts[0].name=\"admin-https\" is the name of a container port the chart already renders",
        ),
        (
            // The Deployment renders names unquoted, so a padded or quoted name
            // would become a different name under YAML; refuse it outright.
            "streamPorts:\n  - {name: \"admin-https \", containerPort: 15432}\n",
            "streamPorts[0].name=\"admin-https \" is not a valid Kubernetes port name",
        ),
        (
            "streamPorts:\n  - {name: '\"admin-https\"', containerPort: 15432}\n",
            "streamPorts[0].name=\"\\\"admin-https\\\"\" is not a valid Kubernetes port name",
        ),
        (
            "streamPorts:\n  - {name: postgres-primary-tcp, containerPort: 15432}\n",
            "is not a valid Kubernetes port name",
        ),
        (
            // An omitted/null ports.proxyHttp leaves the binary on its 8000
            // default, which it still reserves.
            "ports: {proxyHttp: null}\nstreamPorts:\n  - {name: a, containerPort: 8000}\n",
            "streamPorts[0].containerPort=8000 collides with ports.proxyHttp",
        ),
    ];
    for (values, expected) in cases {
        match helm_template(values) {
            None => return,
            Some(Ok(_)) => panic!("must fail render: {values}"),
            Some(Err(stderr)) => assert!(
                stderr.contains(expected),
                "expected {expected:?}, got: {stderr}"
            ),
        }
    }
}

#[test]
fn helm_handles_the_quic_hand_add_on_the_https_port() {
    let quic =
        "streamPorts:\n  - {name: quic, containerPort: 8443, protocol: UDP, service: true}\n";
    // FERRUM_ENABLE_HTTP3 from a valueFrom extraEnv is invisible to the chart,
    // so the documented hand-added UDP port must render.
    match helm_template(quic) {
        None => return,
        Some(Err(stderr)) => panic!("a hand-added QUIC UDP port must render: {stderr}"),
        Some(Ok(manifest)) => assert!(manifest.contains("- name: quic\n")),
    }
    // With HTTP/3 visible to the chart it already renders proxy-h3-udp.
    match helm_template_with(quic, &["env.FERRUM_ENABLE_HTTP3=true"]) {
        None => {}
        Some(Ok(_)) => panic!("a second 8443/UDP container port must fail render"),
        Some(Err(stderr)) => assert!(
            stderr.contains("streamPorts[0] declares 8443/UDP, which the chart already renders as the proxy-h3-udp"),
            "unexpected render error: {stderr}"
        ),
    }
}

#[test]
fn helm_renders_distinct_stream_ports() {
    // A TCP and a UDP listener may share a number; a port the chart has
    // disabled (ports.adminHttps=0) is free for a stream listener; `grpc` is a
    // built-in name only in cp mode.
    let values = "ports: {adminHttps: 0}
streamPorts:
  - {name: dns-tcp, containerPort: 15353, protocol: TCP, service: true}
  - {name: dns-udp, containerPort: 15353, protocol: UDP, service: true}
  - {name: gw-alt-https, containerPort: 9443, protocol: TCP, service: true}
  - {name: grpc, containerPort: 15051, protocol: TCP}
";
    match helm_template(values) {
        None => {}
        Some(Err(stderr)) => panic!("distinct stream ports must render: {stderr}"),
        Some(Ok(manifest)) => {
            assert!(manifest.contains("- name: dns-udp\n"));
            assert!(manifest.contains("- name: gw-alt-https\n"));
            assert!(manifest.contains("- name: grpc\n"));
        }
    }
}

#[test]
fn networkpolicy_opens_every_declared_stream_port() {
    let policy = read("templates/networkpolicy.yaml");
    assert!(
        !policy.contains(".service"),
        "networkpolicy.yaml must not gate a stream port on its `service` switch, which only \
         publishes the port on the proxy Service"
    );
    assert!(
        read("values.yaml").contains("networkPolicy.enabled=true opens every port declared here"),
        "values.yaml must say which stream ports the NetworkPolicy opens"
    );
}

/// The rendered NetworkPolicy document of a release, ending in a newline.
fn network_policy_document(manifest: &str) -> String {
    let document = manifest
        .split("\n---\n")
        .find(|doc| doc.contains("kind: NetworkPolicy"))
        .expect("the release must render a NetworkPolicy");
    format!("{}\n", document.trim_end())
}

#[test]
fn helm_opens_unpublished_stream_ports_in_the_networkpolicy() {
    let published = "- {name: pg, containerPort: 15432, service: true}";
    let unpublished = "- {name: pg, containerPort: 15432, service: false}";
    let omitted = "- {name: pg, containerPort: 15432}";
    for entry in [published, unpublished, omitted] {
        let values = format!(
            "networkPolicy: {{enabled: true}}\nstreamPorts:\n  {entry}\n  \
             - {{name: dns, containerPort: 15353, protocol: UDP}}\n"
        );
        match helm_template(&values) {
            None => return,
            Some(Err(stderr)) => panic!("{entry} must render: {stderr}"),
            Some(Ok(manifest)) => {
                let policy = network_policy_document(&manifest);
                assert!(
                    policy.contains("- protocol: TCP\n          port: 15432\n")
                        && policy.contains("- protocol: UDP\n          port: 15353\n"),
                    "{entry}: every declared stream port must stay open: {policy}"
                );
                assert!(
                    !policy.contains("from:") && !policy.contains("port: 9000"),
                    "{entry}: the admin port must stay closed without selectors: {policy}"
                );
            }
        }
    }
}

#[test]
fn helm_networkpolicy_opens_a_stream_port_without_any_proxy_port() {
    // A stream-only release has no HTTP proxy port, so the unpublished stream
    // port alone must produce the open ingress rule.
    let values = "ports: {proxyHttp: 0, proxyHttps: 0}
networkPolicy: {enabled: true}
streamPorts:
  - {name: pg, containerPort: 15432, service: false}
";
    match helm_template(values) {
        None => {}
        Some(Err(stderr)) => panic!("a stream-only release must render: {stderr}"),
        Some(Ok(manifest)) => {
            let policy = network_policy_document(&manifest);
            assert!(
                policy.contains(
                    "ingress:\n    - ports:\n        - protocol: TCP\n          port: 15432\n"
                ),
                "the stream port must be the open ingress rule: {policy}"
            );
        }
    }
}
