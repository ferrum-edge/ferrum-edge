//! Documentation contract for `docs/kubernetes_deployment.md`.
//!
//! Issues #7795, #7797, #7799, #7800 and #7802: the guide's quickstarts,
//! metrics note, raw-manifest appendix, health-probe note and file-mode reload
//! advice drifted from the chart and the binary. These pins tie each corrected
//! claim to the source it describes.

use std::path::PathBuf;

fn read(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {rel}: {e}"))
}

fn guide() -> String {
    read("docs/kubernetes_deployment.md")
}

fn normalized(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Text from the heading `heading` up to the next heading of the same or a
/// higher level, skipping `#` lines inside fenced code blocks.
fn section<'a>(doc: &'a str, heading: &str) -> &'a str {
    let level = heading.chars().take_while(|c| *c == '#').count();
    let start = doc
        .find(&format!("\n{heading}\n"))
        .unwrap_or_else(|| panic!("kubernetes_deployment.md must keep the {heading:?} section"))
        + 1;
    let mut offset = start + heading.len() + 1;
    let mut in_fence = false;
    for line in doc[offset..].split_inclusive('\n') {
        if line.starts_with("```") {
            in_fence = !in_fence;
        } else if !in_fence {
            let hashes = line.chars().take_while(|c| *c == '#').count();
            if hashes > 0 && hashes <= level && line[hashes..].starts_with(' ') {
                return &doc[start..offset];
            }
        }
        offset += line.len();
    }
    &doc[start..]
}

/// The first fenced code block in `text`.
fn first_code_block(text: &str) -> &str {
    let open = text.find("```").expect("a fenced code block");
    let body_start = open + text[open..].find('\n').expect("fence line") + 1;
    let close = body_start + text[body_start..].find("\n```").expect("closing fence");
    &text[body_start..close]
}

#[test]
fn quickstart_blocks_run_as_pasted_on_a_clean_cluster() {
    // #7799: the database and CP+DP blocks used `kubectl -n ferrum` before
    // anything created the namespace, and the file and database blocks share
    // release `ferrum`.
    let doc = guide();
    let start = doc
        .find("Per-mode quickstarts.")
        .expect("kubernetes_deployment.md must keep the per-mode quickstarts");
    let intro_end = start + doc[start..].find("```").expect("quickstart code block");
    let intro = normalized(&doc[start..intro_end]);
    assert!(
        intro.contains("The three blocks are alternatives: pick the one for your mode.")
            && intro.contains("helm uninstall ferrum -n ferrum"),
        "the quickstarts must say they are alternatives sharing release `ferrum`"
    );
    let text = normalized(&doc);
    assert!(
        text.contains("a database-backed CP delivers none")
            && text.contains("`--set ports.proxyHttps=0`"),
        "the CP + DP quickstart must say its DP HTTPS port needs a certificate"
    );
    assert!(
        intro.contains("also need a PostgreSQL the pods can reach")
            && !intro.contains("runs as pasted"),
        "the quickstarts must state the PostgreSQL prerequisite of the database blocks"
    );
    let block = first_code_block(&doc[start..]);
    let create_ns = "kubectl create namespace ferrum --dry-run=client -o yaml | kubectl apply -f -";
    for marker in ["# Database mode", "# Control plane + data plane pair"] {
        let at = block
            .find(marker)
            .unwrap_or_else(|| panic!("quickstart block must keep {marker:?}"));
        let first_command = block[at..]
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty() && !line.starts_with('#'))
            .expect("a command after the block comment");
        assert_eq!(
            first_command, create_ns,
            "{marker:?} must create the namespace before its first `kubectl -n ferrum`"
        );
    }
    assert!(
        block.contains("helm install ferrum ./charts/ferrum-gateway -n ferrum --create-namespace"),
        "the file block keeps creating the namespace through Helm"
    );
}

#[test]
fn metrics_note_names_the_plugin_recorded_families() {
    // #7795: `/metrics` without the plugin is not empty; only the families the
    // `prometheus_metrics` plugin records stay without samples.
    let doc = guide();
    assert!(
        !doc.contains("returns an empty exposition"),
        "the guide must not claim /metrics is empty without the plugin"
    );
    let text = normalized(&doc);
    assert!(
        text.contains("Without it `/metrics` still serves the always-on core families")
            && text.contains("prometheus_metrics.md#complete-family-inventory"),
        "the metrics note must say what /metrics serves without the plugin"
    );
    let inventory = read("docs/prometheus_metrics.md");
    assert!(
        inventory.contains("\n## Complete family inventory\n"),
        "the linked inventory anchor must exist"
    );
    for family in [
        "ferrum_requests_total",
        "ferrum_request_duration_ms",
        "ferrum_backend_duration_ms",
    ] {
        assert!(
            doc.contains(&format!("`{family}`")),
            "the metrics note must name {family}"
        );
        assert!(
            inventory
                .lines()
                .any(|line| line.starts_with(&format!("| `{family}` |"))),
            "prometheus_metrics.md must list {family}"
        );
    }
    // The inventory's `subsystem` column names the owning emitter, not whether
    // a family needs the plugin: `ferrum_unmatched_requests_total` is owned by
    // `prometheus_metrics` but recorded on every route miss without it.
    assert!(
        !text.contains("shows which families the `prometheus_metrics` plugin records"),
        "the metrics note must not present the subsystem column as plugin dependency"
    );
    assert!(
        text.contains(
            "its `subsystem` column names the owning emitter, not whether a family needs the plugin"
        ),
        "the metrics note must say what the subsystem column means"
    );
    let route_miss = read("src/diagnostic_ref.rs");
    let body = route_miss
        .split("pub(crate) fn record_route_miss(")
        .nth(1)
        .expect("record_route_miss exists");
    let body = &body[..body.find("\n}\n").expect("record_route_miss body ends")];
    assert!(
        body.contains("global_registry().record_unmatched_request("),
        "the example family must stay recorded on every route miss, plugin or not"
    );
}

#[test]
fn raw_manifest_https_port_hints_are_valid_yaml() {
    // The commented hint is meant to be uncommented as-is, so it must be block
    // YAML, not `- name: x, containerPort: n` (a single scalar, not a mapping).
    let doc = guide();
    assert!(
        !doc.contains(", containerPort:"),
        "a container-port hint must not use the invalid inline `name: x, containerPort: n` form"
    );
    let text = normalized(&doc);
    assert!(
        text.contains(
            "# - name: proxy-https # containerPort: 8443 # - name: admin-https # containerPort: 9443"
        ),
        "the single-node manifest must show the HTTPS container-port hint as block YAML"
    );
}

#[test]
fn raw_single_node_manifest_declares_only_listeners_that_start() {
    // #7797: the single-node manifest sets no frontend or admin TLS, so the
    // HTTPS proxy (8443) and admin (9443) listeners never start. Its Deployment
    // and Services must not declare them outside comments.
    let doc = guide();
    let manifest = first_code_block(section(&doc, "### Single-Node Database Mode Example"));
    for line in manifest.lines() {
        let live = line.trim_start();
        if live.starts_with('#') {
            continue;
        }
        for port in ["proxy-https", "admin-https"] {
            assert!(
                !live.contains(port),
                "single-node manifest must not declare {port} without TLS: {line:?}"
            );
        }
        for number in ["containerPort: 8443", "containerPort: 9443", "port: 443"] {
            assert!(
                !live.contains(number),
                "single-node manifest must not declare {number} without TLS: {line:?}"
            );
        }
    }
    assert!(
        normalized(&doc).contains(
            "Publish port 443 there only after configuring frontend TLS; without it nothing \
             listens on 8443"
        ),
        "the LoadBalancer advice must not publish a dead HTTPS port"
    );
}

#[test]
fn raw_control_plane_env_disables_in_pod_kubernetes_watches() {
    // #7797: the binary defaults both to true inside a pod; the chart renders
    // both false for mode=cp, and the raw CP env must match.
    let doc = guide();
    let cp = section(&doc, "### Control Plane");
    let env = first_code_block(cp);
    for name in [
        "FERRUM_K8S_CONTROLLER_ENABLED",
        "FERRUM_K8S_POD_DISCOVERY_ENABLED",
    ] {
        assert!(
            env.contains(&format!("  - name: {name}\n    value: \"false\"")),
            "the raw CP env must set {name}=false"
        );
    }
    assert!(
        !cp.contains("- Container ports: `9000`, `9443`, `50051`"),
        "the CP's 9443 port exists only with admin TLS"
    );
    let helpers = read("charts/ferrum-gateway/templates/_helpers.tpl");
    let deployment = read("charts/ferrum-gateway/templates/deployment.yaml");
    let chart = format!("{helpers}\n{deployment}");
    for name in [
        "FERRUM_K8S_CONTROLLER_ENABLED",
        "FERRUM_K8S_POD_DISCOVERY_ENABLED",
    ] {
        assert!(
            chart.contains(name),
            "the chart must still manage {name}; re-check the raw CP env if it stops"
        );
    }
}

#[test]
fn raw_data_plane_publishes_https_only_with_certificate_material() {
    // #7797 review: a DP binds 8443 but refuses handshakes until it holds a
    // certificate, and the database-backed raw CP delivers no Gateway TLS.
    let doc = guide();
    let dp = section(&doc, "### Data Plane");
    assert!(
        normalized(dp).contains(
            "The database-backed CP above delivers no Gateway TLS, so configure frontend TLS \
             on the DP before publishing 443"
        ),
        "the raw DP section must tie HTTPS publication to certificate material"
    );
    for line in dp.lines() {
        let live = line.trim_start();
        if live.starts_with('#') {
            continue;
        }
        assert!(
            !live.contains("port: 443") && !live.contains("targetPort: 8443"),
            "the raw DP Service must not publish HTTPS without a certificate: {line:?}"
        );
    }
}

#[test]
fn tls_only_health_note_keeps_certificate_verification_visible() {
    // #7802: auto-detection switches to TLS + 9443 but still verifies the
    // admin certificate.
    let doc = normalized(&guide());
    let start = doc
        .find("> **Auto-detection**:")
        .expect("the auto-detection note must stay");
    let note: String = doc[start..].chars().take(900).collect();
    assert!(
        note.contains("Certificate verification still applies")
            && note.contains("keep `--tls-no-verify`"),
        "the auto-detection note must say verification still applies"
    );
    assert!(
        note.contains("Auto-detection applies only when `-p` is omitted"),
        "the auto-detection note must say an explicit -p turns it off"
    );
}

#[test]
fn file_mode_reload_advice_matches_the_chart() {
    // #7800: the chart rolls pods on inline config changes through
    // `checksum/config`, and cannot render a SIGHUP sidecar or
    // `shareProcessNamespace`.
    let doc = guide();
    let reload = normalized(section(&doc, "## File Mode on Kubernetes"));
    for needle in [
        "`checksum/config` annotation",
        "`file.existingConfigMap`",
        "`shareProcessNamespace: true`",
        "does not render sidecar containers or `shareProcessNamespace`",
    ] {
        assert!(
            reload.contains(needle),
            "file-mode reload advice must say: {needle}"
        );
    }
    let deployment = read("charts/ferrum-gateway/templates/deployment.yaml");
    let checksum = deployment
        .lines()
        .position(|line| line.contains("checksum/config:"))
        .expect("chart must keep the checksum/config pod annotation");
    let guard = deployment.lines().nth(checksum - 1).unwrap_or_default();
    assert!(
        guard.contains("file.inlineConfig") && guard.contains("not .Values.file.existingConfigMap"),
        "checksum/config must stay tied to inline config only, as documented: {guard}"
    );
    let schema = read("charts/ferrum-gateway/values.schema.json");
    for key in [
        "\"shareProcessNamespace\"",
        "\"extraContainers\"",
        "\"sidecars\"",
    ] {
        assert!(
            !schema.contains(key),
            "the chart now accepts {key}; update the file-mode reload advice"
        );
    }
}

#[test]
fn mesh_probe_reference_matches_the_chart() {
    // The chart refuses unknown top-level keys, so a listed subtree that the
    // schema lacks makes the render fail.
    let doc = guide();
    let probes = section(&doc, "## Mesh Workload Health Probes");
    let intro = probes.split("| Workload |").next().unwrap_or_default();
    let mut documented: Vec<&str> = intro
        .split('`')
        .filter_map(|token| token.strip_suffix(".probes"))
        .collect();
    documented.sort_unstable();

    let schema: serde_json::Value =
        serde_json::from_str(&read("charts/ferrum-mesh/values.schema.json"))
            .expect("mesh chart schema JSON");
    let mut rendered: Vec<&str> = schema["properties"]
        .as_object()
        .expect("schema properties")
        .iter()
        .filter(|(_, workload)| workload["properties"]["probes"].is_object())
        .map(|(name, _)| name.as_str())
        .collect();
    rendered.sort_unstable();
    assert_eq!(documented, rendered);

    // The webhook serves only POST /mutate, so an HTTP probe cannot pass.
    let example = &probes[probes
        .find("set the injector readiness handler")
        .expect("injector probe example")..];
    let injector = first_code_block(example)
        .split("\ninjector:")
        .nth(1)
        .expect("injector values in the example");
    assert!(
        injector.contains("tcpSocket:") && !injector.contains("httpGet:"),
        "{injector}"
    );
    assert!(
        read("src/modes/injector.rs")
            .contains("if req.method() != Method::POST || req.uri().path() != \"/mutate\" {"),
        "the injector serves more than POST /mutate: revisit the probe advice"
    );
}
