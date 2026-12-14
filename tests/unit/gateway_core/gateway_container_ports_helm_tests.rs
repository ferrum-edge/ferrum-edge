//! Helm/chart contract coverage for issue #7787.
//!
//! The `ferrum-gateway` Deployment declared `proxy-https` (and, with HTTP/3,
//! `proxy-h3-udp`) whenever `ports.proxyHttps` was nonzero, `admin-https`
//! whenever `ports.adminHttps` was nonzero, and both proxy ports in `cp` mode.
//! The gateway binds none of those listeners there (no frontend TLS, no admin
//! TLS, a control plane runs no proxy), so the pod advertised ports that refuse
//! connections, while the Services were already gated correctly. The chart now
//! derives the Deployment ports and the Services from one set of listener
//! predicates in `_helpers.tpl`, and a `cp` release neither declares nor opens
//! `streamPorts` in its NetworkPolicy.

use std::path::PathBuf;

fn chart_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("charts/ferrum-gateway")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(chart_root().join(rel)).unwrap_or_else(|e| {
        panic!("failed to read charts/ferrum-gateway/{rel}: {e}");
    })
}

const PREDICATES: [&str; 4] = [
    "ferrum-gateway.proxyHttpListenerActive",
    "ferrum-gateway.proxyHttpsListenerActive",
    "ferrum-gateway.proxyHttp3ListenerActive",
    "ferrum-gateway.adminHttpsListenerActive",
];

#[test]
fn helpers_define_the_listener_predicates() {
    let helpers = read("templates/_helpers.tpl");
    for name in PREDICATES {
        assert!(
            helpers.contains(&format!("{{{{- define \"{name}\" -}}}}")),
            "_helpers.tpl must define {name}"
        );
    }
}

/// The text of the `- name: <port>` entry's guarding `if` line: the nearest
/// `{{- if` above the entry.
fn guard_of(template: &str, port_name: &str) -> String {
    let entry = template
        .find(&format!("- name: {port_name}\n"))
        .unwrap_or_else(|| panic!("template must declare port {port_name}"));
    let before = &template[..entry];
    let guard = before
        .rfind("{{- if ")
        .unwrap_or_else(|| panic!("port {port_name} must be guarded"));
    before[guard..]
        .split('\n')
        .next()
        .unwrap_or_default()
        .to_string()
}

#[test]
fn deployment_container_ports_use_the_listener_predicates() {
    let deployment = read("templates/deployment.yaml");
    for (port, predicate) in [
        ("proxy-http", "ferrum-gateway.proxyHttpListenerActive"),
        ("proxy-https", "ferrum-gateway.proxyHttpsContainerPort"),
        ("proxy-h3-udp", "ferrum-gateway.proxyHttp3ContainerPort"),
        ("admin-https", "ferrum-gateway.adminHttpsContainerPort"),
    ] {
        let guard = guard_of(&deployment, port);
        assert!(
            guard.contains(predicate),
            "container port {port} must be gated by {predicate} (issue #7787), got: {guard}"
        );
    }
    // The container-port helpers are the listener predicates, widened only when
    // a ferrum.conf may supply TLS the chart cannot see.
    let helpers = read("templates/_helpers.tpl");
    for (helper, listener) in [
        (
            "ferrum-gateway.proxyHttpsContainerPort",
            "ferrum-gateway.proxyHttpsListenerActive",
        ),
        (
            "ferrum-gateway.adminHttpsContainerPort",
            "ferrum-gateway.adminHttpsListenerActive",
        ),
    ] {
        let body = helpers
            .split(&format!("{{{{- define \"{helper}\" -}}}}"))
            .nth(1)
            .and_then(|rest| rest.split("{{- end -}}\n\n").next())
            .unwrap_or_else(|| panic!("_helpers.tpl must define {helper}"));
        assert!(
            body.contains(listener) && body.contains("ferrum-gateway.confFileConfigured"),
            "{helper} must be {listener} or a configured ferrum.conf"
        );
    }
    // Every way the pod can hand the binary a ferrum.conf counts: the env var,
    // its resolver suffixes, a secretFileMounts entry, and a mount covering a
    // path `resolve_settings_path` (src/cli.rs) discovers on its own.
    let conf = helpers
        .split("{{- define \"ferrum-gateway.confFileConfigured\" -}}")
        .nth(1)
        .and_then(|rest| rest.split("{{/* Container-port predicates").next())
        .expect("_helpers.tpl must define ferrum-gateway.confFileConfigured");
    for needle in [
        "\"FERRUM_CONF_PATH\"",
        "\"_VAULT\" \"_AWS\" \"_AZURE\" \"_GCP\" \"_FILE\"",
        ".Values.extraEnv",
        ".Values.secretFileMounts",
        ".Values.extraVolumeMounts",
        "\"/app/ferrum.conf\" \"/app/config/ferrum.conf\" \"/etc/ferrum/ferrum.conf\"",
    ] {
        assert!(
            conf.contains(needle),
            "confFileConfigured must count every ferrum.conf source: {needle}"
        );
    }
    let cli = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/cli.rs"))
        .expect("read src/cli.rs");
    for candidate in [
        "\"./ferrum.conf\"",
        "\"./config/ferrum.conf\"",
        "\"/etc/ferrum/ferrum.conf\"",
    ] {
        assert!(
            cli.contains(candidate),
            "resolve_settings_path changed ({candidate} gone): update the chart's \
             confFileConfigured discovery list to match"
        );
    }
}

#[test]
fn services_and_networkpolicy_share_the_listener_predicates() {
    let service = read("templates/service.yaml");
    for predicate in [
        "ferrum-gateway.proxyHttpListenerActive",
        "ferrum-gateway.proxyHttpsListenerActive",
    ] {
        assert!(
            service.contains(predicate),
            "service.yaml must use {predicate}"
        );
    }
    let admin_service = read("templates/service-admin.yaml");
    assert!(admin_service.contains("ferrum-gateway.adminHttpsListenerActive"));
    let network_policy = read("templates/networkpolicy.yaml");
    assert!(
        network_policy.contains(
            "$streamPorts := ternary list (.Values.streamPorts | default list) (eq .Values.mode \"cp\")"
        ) && network_policy.contains("{{- range $streamPorts }}"),
        "networkpolicy.yaml must not open streamPorts in cp mode, which runs no proxy"
    );
    let deployment = read("templates/deployment.yaml");
    assert!(
        deployment.contains(
            "{{- if ne .Values.mode \"cp\" }}\n            {{- range .Values.streamPorts }}"
        ),
        "deployment.yaml must not declare streamPorts in cp mode, which runs no proxy"
    );
    let helpers = read("templates/_helpers.tpl");
    let published = helpers
        .split("{{- define \"ferrum-gateway.http3ServicePublished\" -}}")
        .nth(1)
        .and_then(|rest| rest.split("{{- end -}}").next())
        .expect("http3ServicePublished define");
    assert!(
        published.contains("ferrum-gateway.proxyHttp3ListenerActive"),
        "the HTTP/3 Service port and Alt-Svc env must follow the same predicate"
    );
}

// ---------------------------------------------------------------------------
// Render coverage through `helm template` whenever a Helm binary is available
// (`FERRUM_TRUSTED_HELM`, else `helm` on PATH). Without one these skip with a
// message: the unit-test runners are not guaranteed to ship Helm.
// ---------------------------------------------------------------------------

/// Rendered Deployment, or `None` when Helm cannot be spawned.
fn rendered_deployment(values_file: &str, sets: &[&str]) -> Option<String> {
    let helm = std::env::var("FERRUM_TRUSTED_HELM").unwrap_or_else(|_| "helm".to_string());
    let chart = chart_root();
    let mut cmd = std::process::Command::new(&helm);
    cmd.arg("template")
        .arg("ferrum")
        .arg(&chart)
        .arg("--namespace")
        .arg("ferrum")
        .arg("-f")
        .arg(chart.join("examples").join(values_file))
        .arg("--show-only")
        .arg("templates/deployment.yaml");
    for set in sets {
        // env values are strings in the schema; everything else here is a
        // boolean or a plain string that `--set` types correctly.
        let flag = if set.starts_with("env.") {
            "--set-string"
        } else {
            "--set"
        };
        cmd.arg(flag).arg(set);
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
        "{values_file} {sets:?} must render: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn container_port_names(deployment: &str) -> Vec<String> {
    let ports = deployment
        .split("\n          ports:\n")
        .nth(1)
        .and_then(|rest| rest.split("\n          env:\n").next())
        .unwrap_or_default();
    ports
        .lines()
        .filter_map(|line| line.trim().strip_prefix("- name: "))
        .map(str::to_string)
        .collect()
}

#[test]
fn helm_omits_ports_whose_listener_does_not_start() {
    let cases: [(&str, &[&str], &[&str]); 9] = [
        (
            // HTTP/3 requested, but no frontend or admin TLS: neither HTTPS
            // listener (nor QUIC) starts.
            "file-values.yaml",
            &["env.FERRUM_ENABLE_HTTP3=true"],
            &["proxy-http", "admin-http"],
        ),
        ("database-values.yaml", &[], &["proxy-http", "admin-http"]),
        (
            // A control plane runs no proxy.
            "cp-values.yaml",
            &[],
            &["admin-http", "grpc"],
        ),
        (
            "file-values.yaml",
            &[
                "env.FERRUM_ENABLE_HTTP3=true",
                "tls.frontend.enabled=true",
                "tls.frontend.secretName=frontend-tls",
                "tls.admin.enabled=true",
                "tls.admin.secretName=admin-tls",
            ],
            &[
                "proxy-http",
                "proxy-https",
                "proxy-h3-udp",
                "admin-http",
                "admin-https",
            ],
        ),
        (
            // A ferrum.conf may carry TLS paths the chart cannot read, so the
            // HTTPS container ports stay declared as before.
            "file-values.yaml",
            &[
                "env.FERRUM_ENABLE_HTTP3=true",
                "env.FERRUM_CONF_PATH=/etc/ferrum/ferrum.conf",
            ],
            &[
                "proxy-http",
                "proxy-https",
                "proxy-h3-udp",
                "admin-http",
                "admin-https",
            ],
        ),
        (
            // So may one named through an external-secret resolver suffix.
            "file-values.yaml",
            &[
                "extraEnv[0].name=FERRUM_CONF_PATH_FILE",
                "extraEnv[0].value=/etc/ferrum/conf-path",
            ],
            &["proxy-http", "proxy-https", "admin-http", "admin-https"],
        ),
        (
            // Or one mounted where the binary discovers it on its own.
            "file-values.yaml",
            &[
                "extraVolumes[0].name=conf",
                "extraVolumes[0].emptyDir.medium=",
                "extraVolumeMounts[0].name=conf",
                "extraVolumeMounts[0].mountPath=/etc/ferrum",
            ],
            &["proxy-http", "proxy-https", "admin-http", "admin-https"],
        ),
        (
            // A mount elsewhere cannot supply a ferrum.conf.
            "file-values.yaml",
            &[
                "extraVolumes[0].name=data",
                "extraVolumes[0].emptyDir.medium=",
                "extraVolumeMounts[0].name=data",
                "extraVolumeMounts[0].mountPath=/var/data",
            ],
            &["proxy-http", "admin-http"],
        ),
        (
            // A dp binds HTTPS without local TLS (CP-delivered Gateway TLS).
            "dp-values.yaml",
            &["env.FERRUM_ENABLE_HTTP3=true"],
            &["proxy-http", "proxy-https", "proxy-h3-udp", "admin-http"],
        ),
    ];
    for (values, sets, expected) in cases {
        let Some(deployment) = rendered_deployment(values, sets) else {
            return;
        };
        assert_eq!(
            container_port_names(&deployment),
            expected,
            "{values} {sets:?}: unexpected container ports"
        );
    }
}

#[test]
fn helm_cp_mode_neither_declares_nor_opens_stream_ports() {
    let helm = std::env::var("FERRUM_TRUSTED_HELM").unwrap_or_else(|_| "helm".to_string());
    let chart = chart_root();
    let output = match std::process::Command::new(&helm)
        .arg("template")
        .arg("ferrum")
        .arg(&chart)
        .arg("--namespace")
        .arg("ferrum")
        .arg("-f")
        .arg(chart.join("examples").join("cp-values.yaml"))
        .arg("--set")
        .arg("networkPolicy.enabled=true")
        .arg("--set-string")
        .arg("networkPolicy.allowedNamespaceSelectors[0].matchLabels.team=edge")
        .arg("--set")
        .arg(
            "streamPorts[0].name=pg,streamPorts[0].containerPort=15432,streamPorts[0].service=true",
        )
        .output()
    {
        Ok(output) => output,
        Err(e) => {
            eprintln!("skipping helm render check: cannot run {helm:?}: {e}");
            return;
        }
    };
    assert!(
        output.status.success(),
        "cp with streamPorts must render: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let manifest = String::from_utf8_lossy(&output.stdout);
    assert!(
        !manifest.contains("15432"),
        "a cp release must neither declare nor open a stream port (it runs no proxy)"
    );
    assert!(manifest.contains("kind: NetworkPolicy"));
    assert!(manifest.contains("port: 50051"));
}
