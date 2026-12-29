//! ferrum-mesh chart contracts for values that must reach the rendered workload
//! exactly once (issues #7297 and #7299), and for the alert defaults. The static
//! tests need no `helm` binary. The `helm_*` tests render the chart: helm is
//! preinstalled on the CI runners, and they fail on CI without it.

use serde::Deserialize;
use std::path::PathBuf;
use std::process::Command;

fn read_chart(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("charts/ferrum-mesh")
        .join(rel);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read charts/ferrum-mesh/{rel}: {e}"))
}

/// `controlPlane.grpcPort` must move the listener, not only the declared
/// container and Service ports, or the Service targets a port nothing serves.
#[test]
fn control_plane_grpc_port_renders_the_listen_address() {
    let template = read_chart("templates/control-plane-deployment.yaml");
    assert!(
        template.contains("containerPort: {{ .Values.controlPlane.grpcPort }}")
            && template.contains("port: {{ .Values.controlPlane.grpcPort }}"),
        "the container port and the Service port must come from controlPlane.grpcPort"
    );
    assert!(
        template.contains(
            "{{- if not (hasKey .Values.controlPlane.env \"FERRUM_CP_GRPC_LISTEN_ADDR\") }}"
        ) && template.contains("- name: FERRUM_CP_GRPC_LISTEN_ADDR")
            && template.contains(
                "value: {{ printf \"0.0.0.0:%v\" .Values.controlPlane.grpcPort | quote }}"
            ),
        "the chart must render FERRUM_CP_GRPC_LISTEN_ADDR from controlPlane.grpcPort \
         unless controlPlane.env sets it"
    );
}

/// `-ebpf-tools` is a strict superset of `-ebpf`; appending `-ebpf` to it names
/// a tag the release pipeline never publishes. Every capture consumer must use
/// the one shared selector.
#[test]
fn ebpf_image_tag_selection_never_double_suffixes() {
    let helpers = read_chart("templates/_helpers.tpl");
    let start = helpers
        .find("{{- define \"ferrum-mesh.ebpfImageTag\" -}}")
        .expect("ferrum-mesh.ebpfImageTag helper must exist");
    let helper = &helpers[start..];
    let helper = &helper[..helper
        .find("{{- end -}}\n{{- end -}}")
        .expect("ebpfImageTag helper must be closed")];
    assert!(
        helper.contains("(hasSuffix \"-ebpf\" $tag) (hasSuffix \"-ebpf-tools\" $tag)"),
        "the helper must leave both -ebpf and -ebpf-tools tags unchanged"
    );

    for (rel, var) in [
        ("templates/node-agent-daemonset.yaml", "$nodeAgentImageTag"),
        ("templates/cni-uninstall-hook.yaml", "$imageTag"),
        ("templates/ambient-daemonset.yaml", "$ambientImageTag"),
    ] {
        let template = read_chart(rel);
        assert!(
            template.contains(&format!("include \"ferrum-mesh.ebpfImageTag\" {var}")),
            "{rel} must select the eBPF tag through ferrum-mesh.ebpfImageTag"
        );
        assert!(
            !template.contains(&format!("printf \"%s-ebpf\" {var}")),
            "{rel} must not append -ebpf itself"
        );
    }
}

/// Env names the chart renders from first-class values must be rejected in the
/// matching workload env map, or the container gets the name twice.
#[test]
fn chart_rendered_env_names_are_reserved() {
    let validation = read_chart("templates/validation.yaml");
    let injector = validation
        .lines()
        .find(|line| line.contains("\"label\" \"injector.env\""))
        .expect("validation.yaml must reserve injector.env names");
    for name in [
        "FERRUM_INJECTOR_LISTEN_ADDR",
        "FERRUM_INJECTOR_REQUIRE_ANNOTATION",
        "FERRUM_INJECTOR_TLS_CERT_PATH",
        "FERRUM_INJECTOR_TLS_KEY_PATH",
    ] {
        assert!(
            injector.contains(&format!("\"{name}\"")),
            "injector.env.{name} must be reserved: the injector Deployment renders it"
        );
    }
    let ambient = validation
        .lines()
        .find(|line| line.contains("\"label\" \"ambient.env\""))
        .expect("validation.yaml must reserve ambient.env names");
    assert!(
        ambient.contains("\"FERRUM_MESH_CAPTURE_MODE\""),
        "ambient.env.FERRUM_MESH_CAPTURE_MODE must be reserved: it renders from ambient.captureMode"
    );

    let helpers = read_chart("templates/_helpers.tpl");
    assert!(
        helpers.contains(
            "{{- if and $tlsClientCaKey (hasKey $env \"FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH\") -}}"
        ),
        "admin.tls.clientCaKey and an env client CA path must not both render"
    );
    assert!(
        helpers.contains("{{- if and $tlsCrlKey (hasKey $env \"FERRUM_TLS_CRL_FILE_PATH\") -}}"),
        "admin.tls.crlKey and an env CRL path must not both render"
    );
}

/// Templates render into the release namespace; a top-level `namespace` value
/// would be a no-op that `--set namespace=...` silently accepts.
#[test]
fn chart_has_no_unused_namespace_value() {
    let values = read_chart("values.yaml");
    assert!(
        !values.lines().any(|line| line.starts_with("namespace:")),
        "values.yaml must not declare a top-level namespace value no template reads"
    );
    let schema = read_chart("values.schema.json");
    assert!(
        !schema.contains("release namespace hint"),
        "values.schema.json must not admit a top-level namespace value"
    );
}

/// The ambient container ports must follow the listen addresses the proxy
/// binds (issue #7297). The listeners are configured only through
/// `ambient.env`, so separate port values would be decorative and could
/// disagree with the real listeners (NodeWaypoint discovery reads
/// `FERRUM_MESH_HBONE_LISTEN_ADDR`, then the named `hbone` port).
#[test]
fn ambient_container_ports_follow_the_listen_addresses() {
    let values = read_chart("values.yaml");
    let schema = read_chart("values.schema.json");
    for key in ["inboundPort", "outboundPort", "hbonePort"] {
        assert!(
            !values.contains(&format!("  {key}:")),
            "values.yaml must not declare ambient.{key}; the port comes from ambient.env"
        );
        assert!(
            !schema.contains(&format!("\"{key}\"")),
            "values.schema.json must not admit ambient.{key}"
        );
    }

    let template = read_chart("templates/ambient-daemonset.yaml");
    assert!(
        !template.contains(".Values.ambient.outboundPort")
            && !template.contains(".Values.ambient.inboundPort")
            && !template.contains(".Values.ambient.hbonePort"),
        "the ambient DaemonSet must not read the removed port values"
    );
    // Defaults must match the binary's DEFAULT_*_LISTEN_ADDR constants.
    for listener in [
        "(list \"outbound\" \"FERRUM_MESH_OUTBOUND_LISTEN_ADDR\" \"127.0.0.1:15001\")",
        "(list \"inbound\" \"FERRUM_MESH_INBOUND_LISTEN_ADDR\" \"0.0.0.0:15006\")",
        "(list \"hbone\" \"FERRUM_MESH_HBONE_LISTEN_ADDR\" \"0.0.0.0:15008\")",
    ] {
        assert!(
            template.contains(listener),
            "the ambient DaemonSet must derive a container port from {listener}"
        );
    }
    assert!(
        template.contains("include \"ferrum-mesh.ambientListenPort\""),
        "container ports must come from the shared ambientListenPort helper"
    );

    let mesh_mode = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/modes/mesh/mod.rs"),
    )
    .expect("read src/modes/mesh/mod.rs");
    for constant in [
        "const DEFAULT_INBOUND_LISTEN_ADDR: &str = \"0.0.0.0:15006\";",
        "const DEFAULT_OUTBOUND_LISTEN_ADDR: &str = \"127.0.0.1:15001\";",
        "const DEFAULT_HBONE_LISTEN_ADDR: &str = \"0.0.0.0:15008\";",
    ] {
        assert!(
            mesh_mode.contains(constant),
            "chart ambient listener defaults drifted from the binary: {constant}"
        );
    }

    let helpers = read_chart("templates/_helpers.tpl");
    let start = helpers
        .find("{{- define \"ferrum-mesh.ambientListenPort\" -}}")
        .expect("ferrum-mesh.ambientListenPort helper must exist");
    let helper = &helpers[start..];
    assert!(
        helper.contains("index .env .name | default .default")
            && helper.contains("{{- if ne ($port | int) 0 -}}"),
        "an ambient.env address must win over the default, and port 0 must omit the port"
    );
}

/// In NodeWaypoint mode the connect hooks redirect to the port of
/// `FERRUM_MESH_OUTBOUND_LISTEN_ADDR` in the node-agent, and the proxy listens
/// on the port of the same variable in its own container. The chart gives both
/// the `ambient.env` value unless `nodeAgent.env` sets the variable itself. Port
/// 0 is not copied while the UDP/DTLS listeners are on, because they need the pod
/// registry, which the node-agent publishes only with outbound capture on.
#[test]
fn node_waypoint_node_agent_gets_the_ambient_outbound_listen_address() {
    let template = read_chart("templates/node-agent-daemonset.yaml");
    assert!(
        template.contains(
            "{{- if and $nodeWaypointRegistryEnabled \
             (hasKey $ambientEnv \"FERRUM_MESH_OUTBOUND_LISTEN_ADDR\") \
             (not $nodeAgentSetsOutboundAddr) \
             (not (include \"ferrum-mesh.udpListenersWithOutboundPortZero\" $ambientEnv)) }}\n            \
             - name: FERRUM_MESH_OUTBOUND_LISTEN_ADDR\n              \
             value: {{ index $ambientEnv \"FERRUM_MESH_OUTBOUND_LISTEN_ADDR\" | quote }}\n"
        ),
        "the node-agent must get ambient.env.FERRUM_MESH_OUTBOUND_LISTEN_ADDR, once, \
         in NodeWaypoint mode"
    );
    // A plain value next to an external source for the same variable makes the
    // binary refuse to start, so both forms must stop the copy.
    assert!(
        template.contains(
            "{{- $nodeAgentSetsOutboundAddr := or \
             (hasKey $nodeAgentEnv \"FERRUM_MESH_OUTBOUND_LISTEN_ADDR\") \
             (include \"ferrum-mesh.envHasExternalSource\" (dict \"env\" $nodeAgentEnv \
             \"name\" \"FERRUM_MESH_OUTBOUND_LISTEN_ADDR\")) -}}"
        ),
        "a nodeAgent.env entry must win, plain or from an external source"
    );

    let node_agent = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/modes/node_agent.rs"),
    )
    .expect("read src/modes/node_agent.rs");
    assert!(
        node_agent.contains("resolve_ferrum_var(\"FERRUM_MESH_OUTBOUND_LISTEN_ADDR\")"),
        "the node-agent must still take its redirect port from the variable the chart renders"
    );
}

/// The chart decides on the suffixes that the binary resolves, so its list must
/// name each of them.
#[test]
fn chart_external_source_suffixes_match_the_binary() {
    let helpers = read_chart("templates/_helpers.tpl");
    let helper = helpers
        .split_once("{{- define \"ferrum-mesh.envHasExternalSource\" -}}")
        .map(|(_, rest)| rest)
        .expect("the chart must define ferrum-mesh.envHasExternalSource");
    let list = helper
        .split_once("range $suffix := list ")
        .and_then(|(_, rest)| rest.split_once(" -}}"))
        .map(|(list, _)| list)
        .expect("the helper must range over a suffix list");
    let mut chart: Vec<&str> = list.split(' ').map(|s| s.trim_matches('"')).collect();
    chart.sort_unstable();
    let mut binary = ferrum_edge::secrets::EXTERNAL_SECRET_SUFFIXES.to_vec();
    binary.sort_unstable();
    assert_eq!(chart, binary);
}

/// Text of one `NOTES.txt` warning, from its opening condition to its `end`.
fn notes_block<'a>(notes: &'a str, condition: &str) -> &'a str {
    let start = notes
        .find(condition)
        .unwrap_or_else(|| panic!("NOTES.txt must contain the condition {condition}"));
    let block = &notes[start..];
    &block[..block
        .find("{{- end }}")
        .expect("the NOTES.txt condition must be closed")]
}

/// The node-agent refuses to start in NodeWaypoint mode without a trusted node
/// source address, and the chart cannot derive one, so the install notes must
/// say that the value is missing.
#[test]
fn notes_warn_when_node_waypoint_has_no_trusted_node_source_address() {
    let notes = read_chart("templates/NOTES.txt");
    let warning = notes_block(&notes, "{{- if not $nodeIpsSet }}");
    assert!(
        warning.contains("WARNING:")
            && warning.contains("nodeAgent.trustedKubeletProbeSourceIps")
            && warning.contains("refuses to start"),
        "the warning must name the value and the effect of leaving it empty"
    );
    for needle in [
        // Blank and comma-only values name no address.
        "$nodeIpsSet := regexMatch \"[^,[:space:]]\" \
         (toString (.Values.nodeAgent.trustedKubeletProbeSourceIps | default \"\"))",
        // The node-agent reads both variables, also from an external source.
        "range $name := list \"FERRUM_NODE_AGENT_NODE_IP\" \"FERRUM_NODE_AGENT_NODE_IPS\"",
    ] {
        assert!(notes.contains(needle), "NOTES.txt must contain {needle}");
    }

    let node_agent = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/modes/node_agent.rs"),
    )
    .expect("read src/modes/node_agent.rs");
    assert!(
        node_agent.contains("requires at least one trusted node"),
        "the warning mirrors the node-agent startup refusal"
    );
}

/// Different ports in the node-agent and the proxy send captured connections to a
/// port without a listener. The chart keeps rendering, so the notes must say it.
/// Hosted CI renders the cases inline in `.github/workflows/ci.yml`.
#[test]
fn notes_warn_when_the_outbound_capture_ports_differ() {
    let notes = read_chart("templates/NOTES.txt");
    let warning = notes_block(
        &notes,
        "{{- else if and (not $ambientExternal) (ne $nodeAgentPort 0) (ne $ambientPort 0) \
         (ne $nodeAgentPort $ambientPort) }}",
    );
    assert!(
        warning.contains("WARNING: nodeAgent.env.FERRUM_MESH_OUTBOUND_LISTEN_ADDR=")
            && warning.contains("{{ $nodeAgentPort }}")
            && warning.contains("{{ $ambientPort }}"),
        "the warning must name the variable and both ports"
    );
    assert!(
        notes
            .contains("{{- if and (hasKey $nodeAgentEnv $outboundVar) (not $nodeAgentExternal) }}"),
        "only a plain node-agent address can be compared"
    );
    for (condition, text) in [
        (
            "{{- if or (not $checked) (gt $nodeAgentPort 65535) }}",
            "WARNING: the chart cannot check the address",
        ),
        (
            "{{- else if and (not $nodeAgentExternal) \
             (include \"ferrum-mesh.udpListenersWithOutboundPortZero\" $ambientEnv) }}",
            "WARNING: ambient.env.FERRUM_MESH_OUTBOUND_LISTEN_ADDR has port 0",
        ),
    ] {
        assert!(
            notes_block(&notes, condition).contains(text),
            "NOTES.txt must contain {text}"
        );
    }
    assert!(
        !read_chart("templates/node-agent-daemonset.yaml")
            .contains("fail (printf \"nodeAgent.env.FERRUM_MESH_OUTBOUND_LISTEN_ADDR"),
        "different ports must not stop the render"
    );
}

/// The control plane refuses a non-loopback plaintext CP gRPC bind at boot
/// (`EnvConfig::validate_cp_dp_grpc_transport_security`), so the chart fails the
/// render instead, accepting the same three escapes the runtime accepts
/// (issue #7298). The guard reads the listen address the chart renders from
/// `controlPlane.grpcPort`.
#[test]
fn control_plane_plaintext_cp_grpc_bind_fails_the_render() {
    let validation = read_chart("templates/validation.yaml");
    let cp_block = &validation[validation
        .find("{{- if .Values.controlPlane.enabled -}}")
        .expect("validation.yaml must validate the control plane")..];
    let cp_block = &cp_block[..cp_block.find("{{- end -}}").expect("closed CP block")];
    assert!(
        cp_block.contains(
            "{{- include \"ferrum-mesh.validateCpGrpcTransport\" (dict \"label\" \"controlPlane.env\" \"env\" .Values.controlPlane.env \"defaultListenAddr\" (printf \"0.0.0.0:%v\" .Values.controlPlane.grpcPort)) -}}"
        ),
        "the control plane must run the CP gRPC transport guard over controlPlane.env"
    );

    let helpers = read_chart("templates/_helpers.tpl");
    let start = helpers
        .find("{{- define \"ferrum-mesh.validateCpGrpcTransport\" -}}")
        .expect("ferrum-mesh.validateCpGrpcTransport helper must exist");
    let helper = &helpers[start..];
    let helper = &helper[..helper
        .find("{{- end -}}\n{{- end -}}")
        .expect("closed helper")];
    for needle in [
        "\"FERRUM_CP_GRPC_LISTEN_ADDR\" | default (.defaultListenAddr | default \"0.0.0.0:50051\")",
        "\"FERRUM_CP_GRPC_TLS_CERT_PATH\"",
        "\"FERRUM_CP_GRPC_TLS_KEY_PATH\"",
        "\"FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT\"",
        "(list \"true\" \"1\" \"yes\")",
        "include \"ferrum-mesh.isLoopbackBind\" $host",
        "(ne ($port | int) 0)",
    ] {
        assert!(
            helper.contains(needle),
            "validateCpGrpcTransport must mirror the runtime check: missing {needle}"
        );
    }

    // The remedy text must point the control plane at TLS or the explicit
    // dev/test opt-in, never at a loopback bind: the control-plane Service
    // targets the pod address, so a loopback listener would serve nothing.
    let message = &helper[helper.find("{{- fail").expect("guard fails the render")..];
    assert!(
        message.contains("FERRUM_CP_GRPC_TLS_CERT_PATH")
            && message.contains("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT")
            && message.contains("development and test only"),
        "the guard must name the TLS pair and the plaintext opt-in as the remedies"
    );
    assert!(
        !message.contains("bind a loopback") && !message.contains("(127.0.0.1:50051)"),
        "the guard must not suggest a loopback CP gRPC bind for the control plane"
    );

    let runtime = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/config/env_config.rs"),
    )
    .expect("read src/config/env_config.rs");
    assert!(
        runtime.contains("fn validate_cp_dp_grpc_transport_security"),
        "the chart guard mirrors EnvConfig::validate_cp_dp_grpc_transport_security"
    );

    let dev = read_chart("examples/development-values.yaml");
    assert!(
        dev.contains("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT: \"true\""),
        "the development example must opt the control plane into plaintext CP gRPC \
         so `-f development-values.yaml` still renders"
    );
}

/// The standalone `ca` component was removed (issue #7298): it ran a second
/// `FERRUM_MODE=cp` process and issued no certificates. No template, value,
/// schema entry or example may bring it back half-wired.
#[test]
fn standalone_mesh_ca_component_is_gone() {
    let chart = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("charts/ferrum-mesh");
    assert!(
        !chart.join("templates/ca-deployment.yaml").exists(),
        "templates/ca-deployment.yaml must stay deleted"
    );
    let values = read_chart("values.yaml");
    assert!(
        !values.contains("\nca:\n"),
        "values.yaml must not declare a top-level ca block"
    );
    let schema = read_chart("values.schema.json");
    assert!(
        !schema.contains("\n    \"ca\": {"),
        "values.schema.json must not accept a top-level ca block"
    );
    for rel in [
        "templates/_helpers.tpl",
        "templates/validation.yaml",
        "templates/serviceaccount.yaml",
        "templates/pdb.yaml",
        "templates/metrics-servicemonitor.yaml",
        "examples/development-values.yaml",
        "examples/production-existing-secrets-values.yaml",
    ] {
        let text = read_chart(rel);
        assert!(
            !text.contains(".Values.ca.")
                && !text.contains("ferrum-mesh-ca\"")
                && !text.contains("\nca:\n"),
            "{rel} must not reference the removed standalone CA"
        );
        assert!(
            !text.contains("plane/CA mode"),
            "{rel} must not describe a CA mode the chart cannot deploy"
        );
    }
    assert!(
        !values.contains("plane/CA mode") && !schema.contains("east-west, CA,"),
        "the values and their schema must not list a CA component"
    );
}

/// Every shipped example must render under the control-plane CP gRPC guard
/// (issue #7298 review, sol F1): the CI chart runtime lint renders each example
/// with no extra flags. The production example therefore carries a complete
/// CP gRPC TLS setup (cert, key, data-plane client CA, and the Secret mount
/// behind those paths) instead of relying on the plaintext opt-in.
#[test]
fn production_example_serves_cp_grpc_over_tls() {
    let prod = read_chart("examples/production-existing-secrets-values.yaml");
    for needle in [
        "FERRUM_CP_GRPC_TLS_CERT_PATH: /etc/ferrum/cp-grpc-tls/tls.crt",
        "FERRUM_CP_GRPC_TLS_KEY_PATH: /etc/ferrum/cp-grpc-tls/tls.key",
        "FERRUM_CP_GRPC_TLS_CLIENT_CA_PATH: /etc/ferrum/cp-grpc-tls/ca.crt",
        "secretName: ferrum-mesh-production-cp-grpc-tls",
        "mountPath: /etc/ferrum/cp-grpc-tls",
    ] {
        assert!(
            prod.contains(needle),
            "the production example must serve CP gRPC over TLS: missing {needle}"
        );
    }
    assert!(
        !prod.contains("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT"),
        "the production example must not opt into plaintext CP gRPC"
    );
}

/// Every chart invocation in the live suites and lab scripts that enables the
/// control plane must satisfy the CP gRPC guard, or the suite dies at its
/// preflight render (issue #7298 review, sol F2 / dsf F1).
#[test]
fn scripted_control_plane_renders_satisfy_the_cp_grpc_guard() {
    fn collect(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "sh") {
                out.push(path);
            }
        }
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut scripts = Vec::new();
    collect(&root.join("tests/k8s"), &mut scripts);
    collect(&root.join("scripts"), &mut scripts);
    let escapes = [
        "FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true",
        "FERRUM_CP_GRPC_TLS_CERT_PATH",
        "FERRUM_CP_GRPC_LISTEN_ADDR=127.0.0.1",
        "examples/development-values.yaml",
        "examples/production-existing-secrets-values.yaml",
    ];
    let mut checked = 0usize;
    for script in &scripts {
        let text = std::fs::read_to_string(script)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", script.display()));
        let logical = text.replace("\\\n", " ");
        for line in logical.lines() {
            let is_helm = ["helm template", "helm install", "helm upgrade"]
                .iter()
                .any(|cmd| line.contains(cmd));
            if !is_helm || !line.contains("controlPlane.enabled=true") {
                continue;
            }
            checked += 1;
            assert!(
                escapes.iter().any(|escape| line.contains(escape)),
                "{} renders the control plane without CP gRPC TLS, a loopback bind, or the \
                 plaintext opt-in, so the chart guard fails it",
                script.display()
            );
        }
    }
    assert!(
        checked >= 3,
        "expected the NodeWaypoint live suite and the Gateway API scripts to render the control plane"
    );
}

/// A `-}}` right before a `---` line trims the newline the separator needs, so
/// the next document starts inside the previous document's last scalar (issue
/// #7638: `protocol: TCP---` silently dropped the last metrics Service while
/// `helm template` still succeeded). No template may end an action with
/// right-trim immediately before a document separator.
#[test]
fn document_separators_are_never_glued_to_the_previous_document() {
    let charts = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("charts");
    let mut checked = 0;
    let mut offenders = Vec::new();
    for chart in std::fs::read_dir(&charts).expect("charts/ must be readable") {
        let templates = chart.expect("chart entry").path().join("templates");
        let Ok(entries) = std::fs::read_dir(&templates) else {
            continue;
        };
        for entry in entries {
            let path = entry.expect("template entry").path();
            let is_template = path
                .extension()
                .is_some_and(|ext| ext == "yaml" || ext == "tpl");
            if !is_template {
                continue;
            }
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            checked += 1;
            let mut previous: Option<&str> = None;
            for (index, line) in text.lines().enumerate() {
                if line.trim_end() == "---"
                    && let Some(prev) = previous
                    && prev.trim_end().ends_with("-}}")
                {
                    offenders.push(format!("{}:{}", path.display(), index + 1));
                }
                if !line.trim().is_empty() {
                    previous = Some(line);
                }
            }
        }
    }
    assert!(checked > 0, "no chart templates were scanned");
    assert!(
        offenders.is_empty(),
        "a right-trimmed action directly before `---` glues documents together: {offenders:?}"
    );
}

// ---------------------------------------------------------------------------
// Render coverage through `helm template`.
// ---------------------------------------------------------------------------

const IMAGE_REPOSITORY: &str = "ferrumedge/ferrum-edge";

/// The rendered chart, helm's error, or `None` when no helm binary is on PATH.
fn helm_template(values: &serde_json::Value) -> Option<Result<String, String>> {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("values.json");
    std::fs::write(&file, values.to_string()).expect("write values");
    let output = Command::new("helm")
        .args(["template", "ferrum"])
        .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("charts/ferrum-mesh"))
        .args(["--namespace", "ferrum", "--kube-version", "1.32.0", "-f"])
        .arg(&file)
        .output();
    let output = match output {
        Ok(output) => output,
        Err(e) => {
            assert!(
                std::env::var_os("CI").is_none(),
                "helm must be available on CI to render the chart: {e}"
            );
            eprintln!("skipping: no helm binary on PATH");
            return None;
        }
    };
    Some(if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    })
}

/// The pod spec of one rendered workload.
fn pod_spec(manifest: &str, kind: &str, name: &str) -> serde_yaml::Value {
    serde_yaml::Deserializer::from_str(manifest)
        .map(|doc| serde_yaml::Value::deserialize(doc).expect("rendered YAML must parse"))
        .find(|doc| doc["kind"] == kind && doc["metadata"]["name"] == name)
        .unwrap_or_else(|| panic!("no {kind} {name} in:\n{manifest}"))["spec"]["template"]["spec"]
        .clone()
}

/// Every container image of a pod spec, init containers included.
fn images(pod: &serde_yaml::Value) -> Vec<String> {
    ["initContainers", "containers"]
        .into_iter()
        .filter_map(|key| pod[key].as_sequence())
        .flatten()
        .map(|container| {
            container["image"]
                .as_str()
                .expect("container image")
                .to_string()
        })
        .collect()
}

/// `<tag>@sha256:<digest>`, with a stand-in digest.
fn pinned(tag: &str) -> String {
    format!("{tag}@sha256:{}", "a".repeat(64))
}

fn assert_images(manifest: &str, kind: &str, name: &str, tag: &str) {
    let images = images(&pod_spec(manifest, kind, name));
    assert!(!images.is_empty(), "{kind} {name} must have containers");
    for image in images {
        assert_eq!(image, format!("{IMAGE_REPOSITORY}:{tag}"), "{kind} {name}");
    }
}

/// A digest names one image, so a pinned tag that already names a capable
/// variant must reach every node-agent consumer byte for byte.
#[test]
fn helm_renders_a_pinned_node_agent_image_verbatim() {
    for tag in [
        pinned("v1-ebpf"),
        pinned("v1-ebpf-tools"),
        "v1-ebpf".to_string(),
        "v1-ebpf-tools".to_string(),
    ] {
        for values in [
            serde_json::json!({
                "image": {"tag": tag},
                "nodeAgent": {"enabled": true, "cni": {"enabled": true}}
            }),
            serde_json::json!({
                "nodeAgent": {"enabled": true, "image": {"tag": tag}, "cni": {"enabled": true}}
            }),
        ] {
            let Some(rendered) = helm_template(&values) else {
                return;
            };
            let manifest = rendered.unwrap_or_else(|e| panic!("{values} must render: {e}"));
            for (kind, name) in [
                ("DaemonSet", "ferrum-mesh-node-agent"),
                ("DaemonSet", "ferrum-mesh-cni-cleanup"),
                ("Job", "ferrum-mesh-cni-cleanup-wait"),
            ] {
                assert_images(&manifest, kind, name, &tag);
            }
        }
    }
}

#[test]
fn helm_suffixes_only_an_unpinned_node_agent_tag() {
    let Some(rendered) = helm_template(&serde_json::json!({
        "image": {"tag": "v1"},
        "nodeAgent": {"enabled": true}
    })) else {
        return;
    };
    assert_images(
        &rendered.expect("a plain tag must render"),
        "DaemonSet",
        "ferrum-mesh-node-agent",
        "v1-ebpf",
    );

    for values in [
        serde_json::json!({
            "image": {"tag": pinned("v1")},
            "nodeAgent": {"enabled": true}
        }),
        serde_json::json!({
            "image": {"tag": pinned("v1-ebpf")},
            "nodeAgent": {"enabled": true, "image": {"tag": pinned("v1")}}
        }),
    ] {
        let Some(rendered) = helm_template(&values) else {
            return;
        };
        let error = rendered.expect_err("a pin without the -ebpf variant must fail the render");
        assert!(
            error.contains("needs the -ebpf image variant")
                && error.contains("<tag>-ebpf@sha256:<digest>")
                && error.contains("nodeAgent.image.tag"),
            "the error must say how to pin the variant: {error}"
        );
    }
}

#[test]
fn helm_selects_the_ambient_image_variant_without_rewriting_a_pin() {
    let ambient = |tag: String| {
        serde_json::json!({
            "image": {"tag": tag},
            "ambient": {"enabled": true},
            "nodeAgent": {"enabled": true}
        })
    };
    let Some(rendered) = helm_template(&ambient(pinned("v1-ebpf-tools"))) else {
        return;
    };
    let manifest = rendered.expect("a pinned tools image satisfies every workload");
    for name in ["ferrum-mesh-ambient", "ferrum-mesh-node-agent"] {
        assert_images(&manifest, "DaemonSet", name, &pinned("v1-ebpf-tools"));
    }

    // A separate node-agent tag keeps the node-agent distroless.
    let mut split = ambient(pinned("v1-ebpf-tools"));
    split["nodeAgent"]["image"]["tag"] = pinned("v1-ebpf").into();
    let Some(rendered) = helm_template(&split) else {
        return;
    };
    let manifest = rendered.expect("the node agent may use its own variant");
    for (name, tag) in [
        ("ferrum-mesh-ambient", "v1-ebpf-tools"),
        ("ferrum-mesh-node-agent", "v1-ebpf"),
    ] {
        assert_images(&manifest, "DaemonSet", name, &pinned(tag));
    }

    for tag in [pinned("v1"), pinned("v1-ebpf")] {
        let Some(rendered) = helm_template(&ambient(tag)) else {
            return;
        };
        let error = rendered.expect_err("the Ambient UDP lifecycle needs the tools variant");
        assert!(
            error.contains("image variant") && error.contains("image.tag"),
            "unexpected render error: {error}"
        );
    }

    // A TCP-only NodeWaypoint runs on the distroless variant.
    let node_waypoint = serde_json::json!({
        "image": {"tag": pinned("v1-ebpf")},
        "ambient": {
            "enabled": true,
            "captureMode": "ebpf",
            "env": {
                "FERRUM_MESH_TOPOLOGY": "node_waypoint",
                "FERRUM_ADMIN_HTTP_PORT": "19091"
            }
        },
        "nodeAgent": {"enabled": true, "proxyMode": "node_waypoint"}
    });
    let Some(rendered) = helm_template(&node_waypoint) else {
        return;
    };
    let manifest = rendered.expect("a pinned -ebpf image satisfies a TCP-only NodeWaypoint");
    for name in ["ferrum-mesh-ambient", "ferrum-mesh-node-agent"] {
        assert_images(&manifest, "DaemonSet", name, &pinned("v1-ebpf"));
    }
}

#[test]
fn helm_keeps_a_shared_pin_for_the_iptables_sidecar_image() {
    let injector = |tag: &str| {
        serde_json::json!({
            "image": {"tag": tag},
            "injector": {
                "enabled": true,
                // Not a real CA: base64 of a PEM header.
                "caBundle": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t",
                "env": {"FERRUM_MESH_CAPTURE_MODE": "iptables"}
            }
        })
    };
    let Some(rendered) = helm_template(&injector(&pinned("v1-ebpf-tools"))) else {
        return;
    };
    let manifest = rendered.expect("a pinned tools image must render");
    let pod = pod_spec(&manifest, "Deployment", "ferrum-mesh-injector");
    let sidecar = pod["containers"][0]["env"]
        .as_sequence()
        .expect("injector env")
        .iter()
        .find(|env| env["name"] == "FERRUM_INJECTOR_SIDECAR_IMAGE")
        .expect("the injector must name the sidecar image");
    assert_eq!(
        sidecar["value"].as_str(),
        Some(format!("{IMAGE_REPOSITORY}:{}", pinned("v1-ebpf-tools")).as_str())
    );

    let Some(rendered) = helm_template(&injector(&pinned("v1-ebpf"))) else {
        return;
    };
    let error = rendered.expect_err("iptables injection needs the tools variant");
    assert!(
        error.contains("needs the -ebpf-tools image variant")
            && error.contains("injector.env.FERRUM_INJECTOR_SIDECAR_IMAGE"),
        "unexpected render error: {error}"
    );
}

/// Mesh mode refuses to start without a workload identity, and both production
/// sources (the SPIRE Agent socket, file SVIDs) are mounts, so every mesh data
/// plane the chart deploys must accept volumes.
#[test]
fn helm_mounts_the_east_west_gateway_identity_volumes() {
    let values = serde_json::json!({
        "eastWest": {
            "enabled": true,
            "env": {
                "FERRUM_MESH_CA_BACKEND": "spire",
                "FERRUM_MESH_SPIRE_AGENT_SOCKET": "/run/spire/sockets/agent.sock"
            },
            "admin": {
                "httpsPort": 9443,
                "tls": {"enabled": true, "secretName": "ew-admin-tls"}
            },
            "extraVolumes": [
                {"name": "spire-agent-socket", "csi": {"driver": "csi.spiffe.io", "readOnly": true}},
                {"name": "gateway-svid", "secret": {"secretName": "ew-gateway-svid"}}
            ],
            "extraVolumeMounts": [
                {"name": "spire-agent-socket", "mountPath": "/run/spire/sockets", "readOnly": true},
                {"name": "gateway-svid", "mountPath": "/etc/ferrum/svid", "readOnly": true}
            ]
        }
    });
    let Some(rendered) = helm_template(&values) else {
        return;
    };
    let manifest = rendered.expect("the east-west gateway must accept identity volumes");
    let pod = pod_spec(&manifest, "Deployment", "ferrum-mesh-east-west");
    let names = |list: &serde_yaml::Value| -> Vec<String> {
        list.as_sequence()
            .expect("a volume list")
            .iter()
            .map(|entry| entry["name"].as_str().expect("volume name").to_string())
            .collect()
    };
    // The chart's own volumes stay in place next to the operator's.
    let expected = ["tmp", "admin-tls", "spire-agent-socket", "gateway-svid"];
    assert_eq!(names(&pod["volumes"]), expected);
    let mounts = &pod["containers"][0]["volumeMounts"];
    assert_eq!(names(mounts), expected);
    assert_eq!(
        pod["volumes"][2]["csi"]["driver"].as_str(),
        Some("csi.spiffe.io")
    );
    assert_eq!(mounts[2]["mountPath"].as_str(), Some("/run/spire/sockets"));
}

fn default_alert_seconds(key: &str) -> u64 {
    let values: serde_yaml::Value =
        serde_yaml::from_str(&read_chart("values.yaml")).expect("parse values.yaml");
    values["observability"]["alerts"][key]
        .as_u64()
        .unwrap_or_else(|| panic!("observability.alerts.{key} must be a whole number"))
}

fn dashboard_panels(file: &str) -> Vec<serde_json::Value> {
    let dashboard: serde_json::Value =
        serde_json::from_str(&read_chart(&format!("dashboards/{file}"))).expect("dashboard JSON");
    dashboard["panels"].as_array().expect("panels").clone()
}

fn threshold(panel: &serde_json::Value, color: &str) -> Option<u64> {
    panel["fieldConfig"]["defaults"]["thresholds"]["steps"]
        .as_array()?
        .iter()
        .find(|step| step["color"] == color)?["value"]
        .as_u64()
}

/// SPIRE and the internal CA issue 1h SVIDs by default and replace them at
/// about half that lifetime. The 1800s limit is a safety margin: below it, a
/// healthy identity never reaches the warning threshold. The warning must also
/// come before the critical alert.
#[test]
fn svid_expiry_alert_defaults_fit_one_hour_svids() {
    let warning = default_alert_seconds("certExpiringSeconds");
    let critical = default_alert_seconds("svidExpiringCriticalSeconds");
    assert!(
        warning < 1800,
        "certExpiringSeconds={warning} leaves no safety margin below the renewal of a 1h SVID"
    );

    let rules = read_chart("templates/alerts-prometheusrule.yaml");
    let hold_seconds = |alert: &str| -> u64 {
        rules
            .split("- alert: ")
            .find(|rule| rule.starts_with(alert))
            .and_then(|rule| {
                rule.lines()
                    .find_map(|line| line.trim().strip_prefix("for: "))
            })
            .and_then(|hold| hold.strip_suffix('m'))
            .and_then(|minutes| minutes.parse::<u64>().ok())
            .unwrap_or_else(|| panic!("{alert} must hold for whole minutes"))
            * 60
    };
    assert!(
        warning - hold_seconds("FerrumMeshCertificateExpiringSoon")
            > critical - hold_seconds("FerrumMeshSvidExpiringCritical"),
        "the expiry warning must fire before the critical alert"
    );

    // The dashboard cannot read chart values, so its numbers are pinned here.
    let panels = dashboard_panels("certificate-posture.json");
    let queries: Vec<&str> = panels
        .iter()
        .filter_map(|panel| panel["targets"][0]["expr"].as_str())
        .collect();
    for seconds in [warning, critical] {
        assert!(
            queries.contains(
                &format!(
                    "sum(ferrum_mesh_cert_expiry_seconds{{source=~\"$source\"}} < bool {seconds})"
                )
                .as_str()
            ),
            "certificate-posture must count the SVIDs below {seconds}s, and show 0 for none"
        );
    }
    let remaining: Vec<&serde_json::Value> = panels
        .iter()
        .filter(|panel| {
            panel["fieldConfig"]["defaults"]["unit"] == "s"
                && panel["targets"][0]["expr"]
                    .as_str()
                    .is_some_and(|expr| expr.contains("ferrum_mesh_cert_expiry_seconds"))
        })
        .collect();
    assert_eq!(remaining.len(), 2, "the expiry table and the minimum stat");
    for panel in remaining {
        assert_eq!(threshold(panel, "green"), Some(warning), "{panel}");
        assert_eq!(threshold(panel, "orange"), Some(critical), "{panel}");
    }
}

/// The control plane does not resend an unchanged slice, so the age of the slice
/// says nothing about the stream: the alert reads the stream state instead.
#[test]
fn stale_config_alert_fires_on_a_lost_stream_not_on_an_old_slice() {
    let rules = read_chart("templates/alerts-prometheusrule.yaml");
    let rule = rules
        .split("- alert: ")
        .find(|rule| rule.starts_with("FerrumMeshControlPlaneConfigStale\n"))
        .expect("the chart must ship FerrumMeshControlPlaneConfigStale");
    assert!(
        rule.contains("expr: ferrum_mesh_config_stream_connected == 0\n"),
        "{rule}"
    );
    // The hold time must outlast an ordinary reconnect with some retries.
    let hold = default_alert_seconds("cpStaleConfigSeconds");
    assert!(
        hold >= 5 * ferrum_edge::util::backoff::BACKOFF_MAX_SECS,
        "cpStaleConfigSeconds={hold} fires while a data plane is still reconnecting"
    );

    let panels = dashboard_panels("mesh-overview.json");
    let freshness = panels
        .iter()
        .find(|panel| {
            panel["targets"][0]["expr"].as_str().is_some_and(|expr| {
                expr.contains("ferrum_mesh_config_last_received_timestamp_seconds")
            })
        })
        .expect("mesh-overview must chart config freshness");
    assert!(
        freshness["targets"][0]["expr"]
            .as_str()
            .is_some_and(|expr| expr.contains("by (namespace, instance)")),
        "one fresh data plane must not hide the others: {freshness}"
    );
    for color in ["yellow", "orange", "red"] {
        assert_eq!(threshold(freshness, color), None, "{freshness}");
    }
}

#[test]
fn helm_renders_the_stale_config_hold_time() {
    // A float would render 1000000 as 1e+06, which is not a duration.
    for (seconds, hold) in [(None, "300s"), (Some(1_000_000), "1000000s")] {
        let mut values = serde_json::json!({
            "observability": {
                "enabled": true,
                "metrics": {
                    "allowedCidrs": "10.0.0.0/8",
                    "serviceMonitor": {"enabled": false},
                    "podMonitor": {"enabled": false}
                }
            }
        });
        if let Some(seconds) = seconds {
            values["observability"]["alerts"]["cpStaleConfigSeconds"] = seconds.into();
        }
        let Some(rendered) = helm_template(&values) else {
            return;
        };
        let manifest = rendered.expect("the bundled alerts must render");
        assert!(
            manifest.contains(&format!(
                "expr: ferrum_mesh_config_stream_connected == 0\n          for: {hold}\n"
            )),
            "cpStaleConfigSeconds={seconds:?} must render as {hold}"
        );
    }
}
