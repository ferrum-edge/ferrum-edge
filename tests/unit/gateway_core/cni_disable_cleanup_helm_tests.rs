//! Static ferrum-mesh chart contracts for removing a chained CNI configuration
//! when `nodeAgent.cni.enabled` is turned off (issue #7853), without requiring
//! a local `helm` binary. The live CNI lifecycle suite covers the node side.

use std::path::PathBuf;

fn read_chart(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("charts/ferrum-mesh")
        .join(rel);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read charts/ferrum-mesh/{rel}: {e}"))
}

fn define_body<'a>(helpers: &'a str, name: &str) -> &'a str {
    let start = helpers
        .find(&format!("{{{{- define \"{name}\" -}}}}"))
        .unwrap_or_else(|| panic!("missing define {name}"));
    let rest = &helpers[start..];
    let end = rest.find("\n{{- define ").unwrap_or(rest.len());
    &rest[..end]
}

/// The disabled-cleanup decision only applies while CNI is off, honors all
/// three modes, and in `auto` keys on the installed DaemonSet carrying either
/// the installer (CNI being turned off now) or the cleanup step itself (sticky,
/// so a node that missed the first disabling rollout is still cleaned).
#[test]
fn disabled_cleanup_helper_detects_a_previous_cni_install() {
    let helpers = read_chart("templates/_helpers.tpl");
    let body = define_body(&helpers, "ferrum-mesh.nodeAgentCniDisabledCleanup");
    assert!(
        body.contains("{{- if and .Values.nodeAgent.enabled (not $cni.enabled) -}}"),
        "cleanup must never render while CNI is on:\n{body}"
    );
    for needle in [
        r#"default "auto" $cni.cleanupWhenDisabled"#,
        r#"eq $mode "always""#,
        r#"eq $mode "auto""#,
        r#"lookup "apps/v1" "DaemonSet" .Release.Namespace "ferrum-mesh-node-agent""#,
        r#""ferrum-cni-installer" "ferrum-cni-disabled-cleanup""#,
    ] {
        assert!(body.contains(needle), "helper lost {needle}:\n{body}");
    }
}

/// The node-agent DaemonSet runs `ferrum-cni uninstall` before the agent when
/// CNI is off and cleanup is needed, scoped to this release's owner, with the
/// host CNI directories mounted, and only in the branch where CNI is off.
#[test]
fn node_agent_runs_owner_scoped_uninstall_while_cni_is_disabled() {
    let ds = read_chart("templates/node-agent-daemonset.yaml");
    let decision = r#"{{- $cniDisabledCleanup := eq (include "ferrum-mesh.nodeAgentCniDisabledCleanup" .) "true" }}"#;
    assert!(
        ds.contains(decision),
        "DaemonSet must use the shared helper"
    );

    let start = ds
        .find("{{- else if $cniDisabledCleanup }}\n      initContainers:")
        .expect("cleanup init container is the else branch of the CNI installer");
    let block = &ds[start
        ..start
            + ds[start..]
                .find("containers:\n        - name: ferrum-edge")
                .expect("main container follows")];
    for needle in [
        "- name: ferrum-cni-disabled-cleanup",
        "- /app/ferrum-cni\n            - uninstall",
        "- name: HOST_BIN_DIR",
        "- name: HOST_CONF_DIR",
        "- name: CONF_FILE_NAME",
        "- name: EXPECTED_OWNER\n              value: {{ $cniOwnerId | quote }}",
        "allowPrivilegeEscalation: false",
        "drop: [\"ALL\"]",
        "- name: host-cni-bin",
        "- name: host-cni-conf",
    ] {
        assert!(
            block.contains(needle),
            "cleanup init container lost {needle}:\n{block}"
        );
    }
    assert!(
        !block.contains("EXPECTED_GENERATION"),
        "the cleanup must remove whichever revision's chain this release owns:\n{block}"
    );
    assert!(
        ds.contains("{{- else if $cniDisabledCleanup }}\n        - name: host-cni-bin"),
        "the cleanup volumes must render with the cleanup container"
    );
}

/// `helm uninstall` must still clean a node that missed the disabling rollout,
/// so the pre-delete hook and its RBAC render whenever the disabled cleanup is
/// active, not only while CNI is on.
#[test]
fn uninstall_hook_stays_while_disabled_cleanup_is_active() {
    for rel in [
        "templates/cni-uninstall-hook.yaml",
        "templates/cni-cleanup-rbac.yaml",
    ] {
        let template = read_chart(rel);
        assert!(
            template.contains(
                "{{- if and .Values.nodeAgent.enabled $cni (or $cni.enabled $cniDisabledCleanup) $uninstall.enabled }}"
            ),
            "{rel} must render while the disabled cleanup is active"
        );
    }
}

/// The value is a closed enum defaulting to `auto`.
#[test]
fn cleanup_when_disabled_is_a_documented_enum() {
    let values = read_chart("values.yaml");
    assert!(values.contains("    cleanupWhenDisabled: auto\n"));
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
