//! ferrum-mesh chart contracts for removing a chained CNI configuration when
//! `nodeAgent.cni.enabled` is turned off (issue #7853). The static tests need no
//! `helm` binary; `the_auto_decision_renders_from_the_installed_daemonset`
//! renders the chart with `lookup` stubbed (helm is preinstalled on the CI
//! runners, and the test fails on CI without it). The live CNI lifecycle suite
//! covers the node side of `ferrum-cni uninstall`.

use std::path::{Path, PathBuf};
use std::process::Command;

const LOOKUP: &str = r#"lookup "apps/v1" "DaemonSet" .Release.Namespace "ferrum-mesh-node-agent""#;

fn chart_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("charts/ferrum-mesh")
}

fn read_chart(rel: &str) -> String {
    let path = chart_dir().join(rel);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read charts/ferrum-mesh/{rel}: {e}"))
}

fn define_body<'a>(helpers: &'a str, name: &str) -> &'a str {
    let start = helpers
        .find(&format!("{{{{- define \"{name}\" -}}}}"))
        .unwrap_or_else(|| panic!("missing define {name}"));
    let rest = &helpers[start..];
    let end = rest[1..]
        .find("{{- define ")
        .map(|i| i + 1)
        .unwrap_or(rest.len());
    &rest[..end]
}

/// The decision applies only while CNI is off and the node-agent is on, and
/// reads the installed DaemonSet through one `lookup`.
#[test]
fn disabled_cleanup_helpers_key_on_the_installed_daemonset() {
    let helpers = read_chart("templates/_helpers.tpl");
    assert_eq!(helpers.matches(LOOKUP).count(), 1, "exactly one lookup");
    let installed = define_body(&helpers, "ferrum-mesh.installedNodeAgentCni");
    assert!(installed.contains(LOOKUP));
    assert!(installed.contains(r#""ferrum-cni-installer" "ferrum-cni-disabled-cleanup""#));
    for env in ["HOST_BIN_DIR", "HOST_CONF_DIR", "CONF_FILE_NAME"] {
        assert!(installed.contains(env), "installed paths lose {env}");
    }
    let decision = define_body(&helpers, "ferrum-mesh.nodeAgentCniDisabledCleanup");
    assert!(
        decision.contains("{{- if and .Values.nodeAgent.enabled (not $cni.enabled) -}}"),
        "cleanup must never render while CNI is on:\n{decision}"
    );
    let validation = read_chart("templates/validation.yaml");
    assert!(validation.contains(r#"{{- include "ferrum-mesh.validateNodeAgentCniRemoval" . -}}"#));
}

/// The node-agent DaemonSet runs an owner-scoped `ferrum-cni uninstall` in the
/// CNI-off branch only, at the helper's (installed) paths.
#[test]
fn node_agent_runs_owner_scoped_uninstall_while_cni_is_disabled() {
    let ds = read_chart("templates/node-agent-daemonset.yaml");
    assert!(ds.contains(
        r#"{{- $cniCleanup := include "ferrum-mesh.nodeAgentCniDisabledCleanup" . | fromJson }}"#
    ));
    let start = ds
        .find("{{- else if $cniDisabledCleanup }}\n      initContainers:")
        .expect("cleanup init container is the else branch of the CNI installer");
    let len = ds[start..]
        .find("containers:\n        - name: ferrum-edge")
        .expect("main container follows");
    let block = &ds[start..start + len];
    for needle in [
        "- name: ferrum-cni-disabled-cleanup",
        "- /app/ferrum-cni\n            - uninstall",
        "value: {{ $cniCleanup.hostBinDir | quote }}",
        "value: {{ $cniCleanup.hostConfDir | quote }}",
        "value: {{ $cniCleanup.confFileName | quote }}",
        "- name: EXPECTED_OWNER\n              value: {{ $cniOwnerId | quote }}",
        "allowPrivilegeEscalation: false",
        "drop: [\"ALL\"]",
    ] {
        assert!(
            block.contains(needle),
            "cleanup init container lost {needle}:\n{block}"
        );
    }
    assert!(!block.contains("$cni.host") && !block.contains("$cni.confFileName"));
    assert!(!block.contains("EXPECTED_GENERATION"));
}

/// `helm uninstall` still cleans a node that missed the disabling rollout.
#[test]
fn uninstall_hook_stays_while_disabled_cleanup_is_active() {
    for rel in [
        "templates/cni-uninstall-hook.yaml",
        "templates/cni-cleanup-rbac.yaml",
    ] {
        assert!(
            read_chart(rel).contains(
                "{{- if and .Values.nodeAgent.enabled $cni (or $cni.enabled $cniDisabledCleanup) $uninstall.enabled }}"
            ),
            "{rel} must render while the disabled cleanup is active"
        );
    }
}

#[test]
fn cleanup_when_disabled_is_a_documented_enum() {
    assert!(read_chart("values.yaml").contains("    cleanupWhenDisabled: auto\n"));
    let schema: serde_json::Value =
        serde_json::from_str(&read_chart("values.schema.json")).expect("schema json");
    let field = schema
        .pointer("/properties/nodeAgent/properties/cni/properties/cleanupWhenDisabled")
        .expect("schema declares cleanupWhenDisabled");
    assert_eq!(
        field.get("enum"),
        Some(&serde_json::json!(["auto", "always", "never"]))
    );
}

// ── Rendering with `lookup` stubbed ─────────────────────────────────────────

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("create dir");
    for entry in std::fs::read_dir(from).expect("read chart dir") {
        let entry = entry.expect("dir entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("copy chart file");
        }
    }
}

/// A chart copy whose `lookup` returns `.Values.fakeInstalledDs` instead.
fn stubbed_chart(root: &Path) -> PathBuf {
    let chart = root.join("ferrum-mesh");
    copy_dir(&chart_dir(), &chart);
    let helpers_path = chart.join("templates/_helpers.tpl");
    let helpers = std::fs::read_to_string(&helpers_path).expect("helpers");
    assert_eq!(helpers.matches(LOOKUP).count(), 1);
    std::fs::write(
        &helpers_path,
        helpers.replace(LOOKUP, "(.Values.fakeInstalledDs | default dict)"),
    )
    .expect("write helpers");
    let schema_path = chart.join("values.schema.json");
    let mut schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&schema_path).expect("schema"))
            .expect("schema json");
    schema["properties"]["fakeInstalledDs"] = serde_json::json!({"type": "object"});
    std::fs::write(&schema_path, schema.to_string()).expect("write schema");
    chart
}

/// The installed DaemonSet `lookup` returns: owned by `release` (Helm's
/// ownership annotations), with `updated` of 3 scheduled pods on the current
/// template.
fn installed_by(
    release: &str,
    updated: u32,
    init_containers: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({"fakeInstalledDs": {
        "metadata": {
            "generation": 4,
            "annotations": {
                "meta.helm.sh/release-name": release,
                "meta.helm.sh/release-namespace": "ferrum"
            }
        },
        "spec": {"template": {"spec": {"initContainers": init_containers}}},
        "status": {
            "observedGeneration": 4,
            "desiredNumberScheduled": 3,
            "updatedNumberScheduled": updated,
            "numberAvailable": updated
        }
    }})
}

fn installed(init_containers: serde_json::Value) -> serde_json::Value {
    installed_by("ferrum", 3, init_containers)
}

/// `helm template --is-upgrade` (the chart reads the installed DaemonSet only
/// on an upgrade), or a fresh install when `upgrade` is false.
fn render_as(
    chart: &Path,
    values: &serde_json::Value,
    sets: &[&str],
    upgrade: bool,
) -> Result<String, String> {
    let file = chart.with_file_name("values-under-test.json");
    std::fs::write(&file, values.to_string()).expect("write values");
    let mut cmd = Command::new("helm");
    cmd.args(["template", "ferrum"])
        .arg(chart)
        .args(["--namespace", "ferrum", "-f"])
        .arg(&file);
    if upgrade {
        cmd.arg("--is-upgrade");
    }
    for set in sets {
        cmd.args(["--set", set]);
    }
    let out = cmd.output().expect("run helm");
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

fn render(chart: &Path, values: &serde_json::Value, sets: &[&str]) -> Result<String, String> {
    render_as(chart, values, sets, true)
}

fn helm_available() -> bool {
    let found = Command::new("helm")
        .arg("version")
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false);
    if !found {
        assert!(
            std::env::var_os("CI").is_none(),
            "helm must be available on CI to exercise the lookup-driven chart decision"
        );
        eprintln!("skipping: no helm binary on PATH");
    }
    found
}

/// Issue #7853 review: the `auto` decision, the installed paths, release
/// ownership and the node-agent removal guard, rendered for real against a
/// stubbed `lookup`.
#[test]
fn the_auto_decision_renders_from_the_installed_daemonset() {
    if !helm_available() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let chart = stubbed_chart(tmp.path());
    let installer = serde_json::json!([
        {"name": "ferrum-cni-rollback", "env": [{"name": "HOST_BIN_DIR", "value": "/wrong"}]},
        {"name": "ferrum-cni-installer", "env": [
            {"name": "HOST_BIN_DIR", "value": "/custom/bin"},
            {"name": "HOST_CONF_DIR", "value": "/custom/net.d"},
            {"name": "CONF_FILE_NAME", "value": "05-custom.conflist"}
        ]}
    ]);
    let cleanup = serde_json::json!([{"name": "ferrum-cni-disabled-cleanup"}]);
    let with_installer = installed(installer.clone());
    let with_cleanup = installed(cleanup.clone());
    let cleanup_mid_rollout = installed_by("ferrum", 1, cleanup);
    let foreign_installer = installed_by("other-release", 3, installer);
    let without = installed(serde_json::json!([{"name": "something-else"}]));
    let cleans = |rendered: &str| rendered.contains("- name: ferrum-cni-disabled-cleanup");
    // The hook DaemonSet itself, not its ServiceAccount or wait Job.
    let hook = |rendered: &str| {
        rendered.contains("kind: DaemonSet\nmetadata:\n  name: ferrum-mesh-cni-cleanup\n")
    };

    for (values, mode, expected) in [
        (&with_installer, "auto", true),
        (&with_cleanup, "auto", true),
        (&without, "auto", false),
        (&foreign_installer, "auto", false),
        (&without, "always", true),
        (&with_installer, "never", false),
    ] {
        let mode_set = format!("nodeAgent.cni.cleanupWhenDisabled={mode}");
        let rendered = render(&chart, values, &["nodeAgent.enabled=true", &mode_set])
            .unwrap_or_else(|e| panic!("render {mode}: {e}"));
        assert_eq!(cleans(&rendered), expected, "{mode} cleanup for {values}");
        assert_eq!(
            hook(&rendered),
            expected,
            "{mode} uninstall hook for {values}"
        );
    }

    // A fresh install never reads (or trusts) an existing DaemonSet.
    let rendered = render_as(&chart, &with_installer, &["nodeAgent.enabled=true"], false)
        .expect("render install");
    assert!(!cleans(&rendered) && !hook(&rendered));

    // The node-agent's cleanup AND the uninstall hook use the installed paths,
    // never the rollback container's or the values'.
    let rendered = render(&chart, &with_installer, &["nodeAgent.enabled=true"]).expect("render");
    for (needle, count) in [
        ("value: \"/custom/bin\"", 2),
        ("value: \"/custom/net.d\"", 2),
        ("value: \"05-custom.conflist\"", 2),
        ("path: /custom/bin\n", 2),
        ("path: /custom/net.d\n", 2),
    ] {
        assert_eq!(
            rendered.matches(needle).count(),
            count,
            "{needle}:\n{rendered}"
        );
    }
    assert!(!rendered.contains("/wrong"));
    assert!(!rendered.contains("00-ferrum.conflist"));

    // CNI on: the installer, never the cleanup.
    let rendered = render(
        &chart,
        &with_installer,
        &["nodeAgent.enabled=true", "nodeAgent.cni.enabled=true"],
    )
    .expect("render");
    assert!(!cleans(&rendered));

    // Removing the node-agent is refused while its installer is live, and
    // while the cleanup rollout has not reached every node…
    for values in [&with_installer, &cleanup_mid_rollout] {
        let error = render(&chart, values, &["nodeAgent.enabled=false"])
            .expect_err("removing the node-agent before the chain is gone must fail");
        assert!(error.contains("issue #7853"), "{error}");
    }
    // …but not when the operator opts out, after a finished cleanup rollout,
    // for another release's DaemonSet, or on a fresh install.
    render(
        &chart,
        &with_installer,
        &[
            "nodeAgent.enabled=false",
            "nodeAgent.cni.cleanupWhenDisabled=never",
        ],
    )
    .expect("never skips the guard");
    render(&chart, &with_cleanup, &["nodeAgent.enabled=false"]).expect("finished cleanup");
    render(&chart, &foreign_installer, &["nodeAgent.enabled=false"]).expect("foreign release");
    render_as(&chart, &with_installer, &["nodeAgent.enabled=false"], false).expect("fresh install");
}
