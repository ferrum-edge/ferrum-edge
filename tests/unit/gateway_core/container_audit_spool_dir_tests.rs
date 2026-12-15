//! The distroless runtime images must ship the default admin audit spool
//! directory owned by the non-root user (issue #7677).
//!
//! UID 65532 cannot create `/var/lib/ferrum/audit-spool` under the root-owned
//! `/var/lib`, and a fresh named volume mounted there copies its owner from the
//! image directory. Without the staged directory, `FERRUM_ADMIN_AUDIT_ENABLED`
//! silently degrades to memory-only delivery in the published images.

use ferrum_edge::admin::audit::AUDIT_SPOOL_DIR_DEFAULT;

const SPOOL_DIR: &str = "/var/lib/ferrum/audit-spool";
const SPOOL_PARENT_COPY_SUFFIX: &str = " /var/lib/ferrum/ /var/lib/ferrum/";

/// The distroless runtime stage of each image, as `(file, contents, stage
/// header)`. The stage runs as the base image's non-root user.
const RUNTIME_STAGES: &[(&str, &str, &str)] = &[
    (
        "Dockerfile",
        include_str!("../../../Dockerfile"),
        "FROM runtime-base AS runtime-common",
    ),
    (
        "Dockerfile.release",
        include_str!("../../../Dockerfile.release"),
        "FROM gcr.io/distroless/cc-debian13:nonroot@",
    ),
];

/// Lines of the stage that starts at the line beginning with `header`, up to
/// the next `FROM` line.
fn stage_lines<'a>(file: &str, dockerfile: &'a str, header: &str) -> Vec<&'a str> {
    let mut lines = dockerfile
        .lines()
        .skip_while(|line| !line.starts_with(header));
    let first = lines
        .next()
        .unwrap_or_else(|| panic!("{file}: no stage starting with `{header}`"));
    std::iter::once(first)
        .chain(lines.take_while(|line| !line.starts_with("FROM ")))
        .collect()
}

#[test]
fn images_stage_the_default_spool_path() {
    assert_eq!(
        AUDIT_SPOOL_DIR_DEFAULT, SPOOL_DIR,
        "the audit spool default moved: update Dockerfile, Dockerfile.release and docs/docker.md"
    );
}

#[test]
fn runtime_images_ship_the_spool_owned_by_the_non_root_user() {
    for (file, dockerfile, header) in RUNTIME_STAGES {
        assert!(
            dockerfile.contains(&format!("mkdir -m 0700 {SPOOL_DIR}")),
            "{file}: the staging stage must create {SPOOL_DIR} with mode 0700"
        );
        let copied = stage_lines(file, dockerfile, header).iter().any(|line| {
            line.starts_with("COPY --from=")
                && line.contains("--chown=65532:65532")
                && line.ends_with(SPOOL_PARENT_COPY_SUFFIX)
        });
        assert!(
            copied,
            "{file}: the runtime stage `{header}` must copy /var/lib/ferrum/ with \
             --chown=65532:65532, so the spool keeps its 0700 mode and a fresh \
             named volume mounted at {SPOOL_DIR} inherits the non-root owner"
        );
    }
}
