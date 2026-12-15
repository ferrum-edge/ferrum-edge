//! Shutdown-budget documentation contract for issue #7788.
//!
//! Every serving mode runs an audit step bounded by
//! `clamp(FERRUM_SHUTDOWN_DRAIN_SECONDS, 5, 60)` during shutdown: `database`
//! and `cp` drain to the database (`admin::audit::shutdown`), `file` and `dp`
//! deliver locally retained events
//! (`admin::audit::shutdown_local_retention_delivery`). The chart already
//! budgets the term in every mode; the docs used to scope it to database/cp,
//! which under-sizes `terminationGracePeriodSeconds` for file and dp by 30s.

use std::path::PathBuf;

fn read(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {rel}: {e}"))
}

fn normalized(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn every_mode_bounds_its_shutdown_audit_step_by_the_clamped_drain() {
    for (mode_file, call) in [
        ("src/modes/database.rs", "crate::admin::audit::shutdown("),
        (
            "src/modes/control_plane.rs",
            "crate::admin::audit::shutdown(",
        ),
        (
            "src/modes/file.rs",
            "crate::admin::audit::shutdown_local_retention_delivery(",
        ),
        (
            "src/modes/data_plane.rs",
            "crate::admin::audit::shutdown_local_retention_delivery(",
        ),
    ] {
        let source = read(mode_file);
        let at = source
            .find(call)
            .unwrap_or_else(|| panic!("{mode_file} must run its shutdown audit step ({call})"));
        let window: String = source[at..].chars().take(300).collect();
        assert!(
            normalized(&window).contains("shutdown_drain_seconds .clamp(5, 60)")
                || normalized(&window).contains("shutdown_drain_seconds.clamp(5, 60)"),
            "{mode_file}: the audit step must stay bounded by clamp(drain, 5, 60); \
             update docs/graceful_shutdown.md and the chart budget if it changes"
        );
    }
}

#[test]
fn shutdown_docs_charge_the_audit_step_in_every_mode() {
    let graceful = normalized(&read("docs/graceful_shutdown.md"));
    for needle in [
        "**Audit flush** (every mode) — bounded by `clamp(FERRUM_SHUTDOWN_DRAIN_SECONDS, 5, 60)` seconds.",
        "file and dp modes deliver the events their local retention worker holds",
        "| Audit flush (every mode) | 30s (`clamp(30, 5, 60)`) |",
        "+ clamp(drain, 5, 60) # audit flush (every mode)",
    ] {
        assert!(
            graceful.contains(needle),
            "docs/graceful_shutdown.md must charge the audit step in every mode: {needle}"
        );
    }
    for (path, needle) in [
        (
            "docs/configuration.md",
            "audit flush (every mode), observability delivery",
        ),
        (
            "charts/ferrum-gateway/README.md",
            "audit flush `clamp(drain, 5, 60)` (every mode)",
        ),
        (
            "charts/ferrum-gateway/README.md",
            "admin audit delivery (to the database in `database`/`cp`, from local retention in `file`/`dp`)",
        ),
        (
            "charts/ferrum-gateway/values.yaml",
            "flushes admin audit delivery (every mode)",
        ),
        (
            "charts/ferrum-gateway/templates/_helpers.tpl",
            "audit flush (clamp(drain, 5, 60)s; every mode",
        ),
    ] {
        assert!(
            normalized(&read(path)).contains(needle),
            "{path} must charge the audit step in every mode: {needle}"
        );
    }
    for path in [
        "docs/graceful_shutdown.md",
        "docs/configuration.md",
        "charts/ferrum-gateway/README.md",
        "charts/ferrum-gateway/values.yaml",
        "charts/ferrum-gateway/templates/_helpers.tpl",
    ] {
        let text = normalized(&read(path)).to_lowercase();
        for stale in [
            "audit flush (database/cp)",
            "audit flush on database/cp",
            "database/cp only)",
            "audit spool (database/cp)",
            "audit spool (`database`/`cp`)",
            "audit flush** (database and cp modes)",
        ] {
            assert!(
                !text.contains(stale),
                "{path} still scopes the shutdown audit step to database/cp: {stale}"
            );
        }
    }
}

/// The chart charges the audit term in file and dp too. Runs when a Helm
/// binary is available (`FERRUM_TRUSTED_HELM`, else `helm` on PATH).
#[test]
fn helm_budget_charges_the_audit_term_in_file_and_dp() {
    let helm = std::env::var("FERRUM_TRUSTED_HELM").unwrap_or_else(|_| "helm".to_string());
    let chart = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("charts/ferrum-gateway");
    for example in ["file-values.yaml", "dp-values.yaml"] {
        let output = match std::process::Command::new(&helm)
            .arg("template")
            .arg("ferrum")
            .arg(&chart)
            .arg("--namespace")
            .arg("ferrum")
            .arg("-f")
            .arg(chart.join("examples").join(example))
            .arg("--set")
            .arg("terminationGracePeriodSeconds=100")
            .output()
        {
            Ok(output) => output,
            Err(e) => {
                eprintln!("skipping helm render check: cannot run {helm:?}: {e}");
                return;
            }
        };
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success()
                && stderr.contains("must be at least 108")
                && stderr.contains("audit 30s"),
            "{example}: a 100s grace period must be refused with the audit term charged: {stderr}"
        );
    }
}
