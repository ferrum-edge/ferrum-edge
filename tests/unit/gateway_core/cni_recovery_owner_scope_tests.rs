//! Owner scoping of the documented node-recovery `ferrum-cni uninstall`
//! (issue #7792).
//!
//! `ferrum-cni uninstall` checks the owner only when `EXPECTED_OWNER` is set.
//! The chart's uninstall hook and node-agent set it; the manual recovery
//! command in `docs/node_agent.md` ("Recovering a node") must set it too, or
//! on a node shared by two Ferrum releases it removes the other release's
//! chain.

use std::path::PathBuf;

use ferrum_edge::cni::install::{CniOwnership, CniUninstallConfig};

fn read(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {rel}: {e}"))
}

fn uninstall(expected_owner: Option<&str>) -> CniUninstallConfig {
    CniUninstallConfig {
        host_bin_dir: "/opt/cni/bin".to_string(),
        host_conf_dir: "/etc/cni/net.d".to_string(),
        conf_file_name: "00-ferrum.conflist".to_string(),
        expected_owner: expected_owner.map(str::to_string),
        expected_generation: None,
    }
}

fn installed_by(owner: &str) -> CniOwnership {
    CniOwnership {
        owner: owner.to_string(),
        generation: "pod-uid-1".to_string(),
    }
}

#[test]
fn uninstall_without_expected_owner_claims_any_ferrum_release() {
    // The hazard the recovery docs warn about: with no EXPECTED_OWNER every
    // Ferrum-marked chain is in scope, whichever release installed it.
    let unscoped = uninstall(None);
    assert!(unscoped.owns(&installed_by("ferrum-blue/ferrum-mesh")));
    assert!(unscoped.owns(&installed_by("ferrum-green/ferrum-mesh")));
}

#[test]
fn uninstall_with_expected_owner_claims_only_that_release() {
    let scoped = uninstall(Some("ferrum-blue/ferrum-mesh"));
    assert!(scoped.owns(&installed_by("ferrum-blue/ferrum-mesh")));
    assert!(
        !scoped.owns(&installed_by("ferrum-green/ferrum-mesh")),
        "EXPECTED_OWNER must keep another release's chain out of scope"
    );
}

#[test]
fn documented_recovery_command_is_scoped_to_the_owner() {
    let doc = read("docs/node_agent.md");
    let start = doc
        .find("\n### Recovering a node\n")
        .expect("node_agent.md must keep the Recovering a node section");
    let section = &doc[start..];
    let section = &section[..section[1..]
        .find("\n### ")
        .map_or(section.len(), |end| end + 1)];
    let command_at = section
        .find("ferrum-cni uninstall\n")
        .expect("the recovery section must keep the ferrum-cni uninstall command");
    let fence_at = section[..command_at]
        .rfind("```bash\n")
        .expect("the uninstall command must be in a bash block");
    let command = &section[fence_at..command_at];
    assert!(
        command.contains("EXPECTED_OWNER=<owner from step 1>"),
        "the documented recovery command must set EXPECTED_OWNER: {command}"
    );
    let text = section.split_whitespace().collect::<Vec<_>>().join(" ");
    for needle in [
        "Note the `owner` value",
        "If it names another release, stop",
        "Always set `EXPECTED_OWNER`. Without it `ferrum-cni uninstall` removes any Ferrum-marked chain",
    ] {
        assert!(
            text.contains(needle),
            "the recovery section must explain the owner check: {needle}"
        );
    }
    assert!(
        doc.contains(
            "| Owned by a different release / generation (when `EXPECTED_OWNER` / \
             `EXPECTED_GENERATION` is set) | retained | retained | 0 |"
        ),
        "the uninstall table must say the owner row needs EXPECTED_OWNER"
    );
}

#[test]
fn chart_cleanup_paths_keep_setting_expected_owner() {
    // The chart's own uninstall paths are scoped; the docs say so.
    for template in [
        "charts/ferrum-mesh/templates/cni-uninstall-hook.yaml",
        "charts/ferrum-mesh/templates/node-agent-daemonset.yaml",
    ] {
        assert!(
            read(template).contains("- name: EXPECTED_OWNER"),
            "{template} must keep scoping ferrum-cni cleanup with EXPECTED_OWNER"
        );
    }
}
