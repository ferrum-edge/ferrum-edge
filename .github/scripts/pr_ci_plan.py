#!/usr/bin/env python3
"""Select full or lightweight CI for a pull request's changed files."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

from live_suite_path_filter import self_test as live_suite_self_test


# This planner is copied from the trusted base branch before CI executes it.
# Keeping the action/tool policy here means a pull request cannot weaken the
# scanner it is evaluated by, and avoids adding a new executable surface to the
# Cross-protected CI workflow.
ACTION_SHA40 = re.compile(r"^[0-9a-f]{40}$")
ACTION_DOCKER_SHA256 = re.compile(r"^docker://[^@\s]+@sha256:[0-9a-f]{64}$")
ACTION_DOCKER_FROM_SHA256 = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")
ACTION_USES_VALUE = (
    r'(?:"[^"\r\n]*"|\'[^\'\r\n]*\'|\$\{\{[^\r\n]*\}\}|[^\s,#}]+)'
)
ACTION_USES_KEY = r'(?:uses|"uses"|\'uses\')'
ACTION_USES_BLOCK = re.compile(
    rf"^\s*(?:-\s*)?(?P<key>{ACTION_USES_KEY})\s*:\s*"
    rf"(?P<ref>{ACTION_USES_VALUE})\s*(?:#.*)?$",
    re.MULTILINE,
)
ACTION_USES_FLOW = re.compile(
    rf"(?:^|[{{,])\s*(?P<key>{ACTION_USES_KEY})\s*:\s*"
    rf"(?P<ref>{ACTION_USES_VALUE})"
    r"(?=\s*(?:[,}]|#|$))",
    re.MULTILINE,
)
ACTION_USES_DECLARATION = re.compile(
    rf"(?:^|[{{,])\s*(?:-\s*)?(?P<key>{ACTION_USES_KEY})\s*:",
    re.MULTILINE,
)
ACTION_FOLDED_RUN = re.compile(
    r"^(?P<indent> *)(?:-\s*)?(?:run|\"run\"|'run')\s*:\s*>[+-]?\s*(?:#.*)?$"
)
ACTION_DOCKER_FROM = re.compile(
    r"^\s*FROM(?:\s+--platform=\S+)?\s+(?P<image>\S+)",
    re.IGNORECASE | re.MULTILINE,
)
ACTION_PIPE_TO_SHELL = re.compile(
    r"(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:bash|sh)\b",
    re.IGNORECASE,
)
ACTION_MUTABLE_HELM_INSTALL = re.compile(
    r"raw\.githubusercontent\.com/helm/helm/"
    r"(?:refs/heads/)?[^/\s]+/[^\s]*(?:get-helm-3|install[^\s]*)|"
    r"https://raw\.githubusercontent\.com/[^/\s]+/[^/\s]+/"
    r"(?:refs/heads/)?(?:main|master)/[^\s]*install|"
    r"get\.helm\.sh/helm-install",
    re.IGNORECASE,
)
ACTION_DIRECT_K8S_TOOL_DOWNLOAD = re.compile(
    r"(?:kind\.sigs\.k8s\.io/dl/|"
    r"github\.com/kubernetes-sigs/kind/releases/download/|"
    r"dl\.k8s\.io/release/.*/kubectl|"
    r"cdn\.dl\.k8s\.io/release/.*/kubectl|"
    r"storage\.googleapis\.com/kubernetes-release/release/.*/kubectl|"
    r"go\s+install\s+sigs\.k8s\.io/kind@|"
    r"get\.helm\.sh/helm-)",
    re.IGNORECASE,
)
ACTION_DISALLOWED_HELM = re.compile(r"^azure/setup-helm(?:@|$)", re.IGNORECASE)

_LINE_CONTINUATION_RE = re.compile(r"\\\r?\n[ \t]*")


def normalize_action_uses_ref(raw: str) -> str:
    ref = raw.strip()
    if len(ref) >= 2 and ref[0] == ref[-1] and ref[0] in {"\"", "'"}:
        ref = ref[1:-1].strip()
    return ref


def action_pin_status(raw: str) -> tuple[bool, str]:
    """Validate one parsed `uses:` value without resolving untrusted paths."""
    ref = normalize_action_uses_ref(raw)
    if not ref:
        return False, "empty uses reference"
    if "${{" in ref:
        return False, f"dynamic or partially interpolated uses ref: {ref}"
    if ref.startswith("./"):
        # Local dependencies have no @ref syntax. Treat every character as path data
        # so an embedded `@../` cannot hide traversal from the parts check.
        local = ref
        if "\\" in local:
            return False, f"local dependency path must use forward slashes: {ref}"
        parts = PurePosixPath(local).parts
        local_action = (
            len(parts) >= 3 and tuple(parts[:2]) == (".github", "actions")
        )
        local_workflow = (
            len(parts) == 3
            and tuple(parts[:2]) == (".github", "workflows")
            and PurePosixPath(parts[-1]).suffix in {".yml", ".yaml"}
        )
        if ".." in parts or not (local_action or local_workflow):
            return False, f"local dependency outside approved GitHub paths: {ref}"
        if local_workflow:
            return True, "repository-local reusable workflow"
        return True, "repository-local action"
    if ref.startswith(("../", "/")):
        return False, f"local dependency outside approved GitHub paths: {ref}"
    if ref.startswith("docker://"):
        if not ACTION_DOCKER_SHA256.fullmatch(ref):
            return False, f"mutable Docker uses ref (require @sha256 digest): {ref}"
        return True, "digest-pinned Docker image"
    if "@" not in ref:
        return False, f"missing action pin (@ref): {ref}"
    name, pin = ref.rsplit("@", 1)
    if not name:
        return False, f"missing action name: {ref}"
    if ACTION_DISALLOWED_HELM.match(name):
        return (
            False,
            "azure/setup-helm is disallowed; use "
            "./.github/actions/setup-kubernetes-tools",
        )
    if not ACTION_SHA40.fullmatch(pin):
        return False, f"mutable action ref (not a 40-char SHA): {ref}"
    return True, "sha-pinned"


def find_action_uses_refs(text: str) -> list[tuple[int, str]]:
    """Extract block and flow-style `uses:` values, including spaced expressions."""
    refs: list[tuple[int, str]] = []
    seen: set[tuple[int, int]] = set()
    for pattern in (ACTION_USES_BLOCK, ACTION_USES_FLOW):
        for match in pattern.finditer(text):
            span = match.span("ref")
            if span in seen:
                continue
            seen.add(span)
            line_no = text.count("\n", 0, match.start("ref")) + 1
            refs.append((line_no, normalize_action_uses_ref(match.group("ref"))))
    return sorted(refs)


def find_unparsed_action_uses_lines(text: str) -> list[int]:
    """Fail closed when a `uses:` declaration is not parsed by an approved shape."""
    parsed_keys: set[tuple[int, int]] = set()
    for pattern in (ACTION_USES_BLOCK, ACTION_USES_FLOW):
        parsed_keys.update(match.span("key") for match in pattern.finditer(text))
    return [
        text.count("\n", 0, match.start("key")) + 1
        for match in ACTION_USES_DECLARATION.finditer(text)
        if match.span("key") not in parsed_keys
    ]


def folded_run_views(text: str) -> list[tuple[int, str]]:
    """Return folded YAML `run: >` bodies as the shell text they approximate."""
    lines = text.splitlines()
    views: list[tuple[int, str]] = []
    index = 0
    while index < len(lines):
        match = ACTION_FOLDED_RUN.match(lines[index])
        if match is None:
            index += 1
            continue
        parent_indent = len(match.group("indent"))
        body: list[str] = []
        cursor = index + 1
        while cursor < len(lines):
            line = lines[cursor]
            if not line.strip():
                body.append("")
                cursor += 1
                continue
            indentation = len(line) - len(line.lstrip(" "))
            if indentation <= parent_indent:
                break
            body.append(line.strip())
            cursor += 1
        views.append((index + 1, " ".join(body)))
        index = cursor
    return views


def action_policy_yaml_files(repo_root: Path) -> tuple[list[Path], list[str]]:
    workflows = repo_root / ".github" / "workflows"
    actions = repo_root / ".github" / "actions"
    failures: list[str] = []
    if not workflows.is_dir():
        failures.append("missing .github/workflows directory")
    if not actions.is_dir():
        failures.append("missing .github/actions directory")
    files = [*workflows.glob("*.yml"), *workflows.glob("*.yaml")]
    # Local actions may be nested more than one directory below
    # `.github/actions`; scan every manifest so nesting cannot bypass policy.
    files.extend(actions.rglob("action.yml"))
    files.extend(actions.rglob("action.yaml"))
    # A local Docker action is only as immutable as every base image in its
    # Dockerfile. Scan conventional and suffixed Dockerfile names recursively.
    files.extend(actions.rglob("Dockerfile"))
    files.extend(actions.rglob("Dockerfile.*"))
    for scan_root in (workflows, actions):
        if not scan_root.is_dir():
            continue
        for path in scan_root.rglob("*"):
            if path.is_symlink():
                failures.append(
                    f"{action_policy_relative_path(path, repo_root)}: "
                    "workflow/action policy paths must not be symlinks"
                )
    if not files:
        failures.append("no workflow or composite-action YAML found")
    return sorted(set(files)), failures


def action_policy_relative_path(path: Path, repo_root: Path) -> str:
    try:
        return path.relative_to(repo_root).as_posix()
    except ValueError:
        return str(path)


def scan_action_policy_text(
    text: str,
    rel: str,
    *,
    allow_direct_downloads: bool,
) -> list[str]:
    failures: list[str] = []
    for line_no in find_unparsed_action_uses_lines(text):
        failures.append(
            f"{rel}:{line_no}: uses declaration has an unsupported or "
            "unparseable value"
        )
    for line_no, ref in find_action_uses_refs(text):
        ok, reason = action_pin_status(ref)
        if not ok:
            failures.append(f"{rel}:{line_no}: {reason}")

    pipe_found = False
    mutable_helm_found = False
    direct_download_found = False
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if ACTION_PIPE_TO_SHELL.search(line):
            pipe_found = True
            failures.append(
                f"{rel}:{line_no}: pipe-to-shell installer is forbidden"
            )
        if ACTION_MUTABLE_HELM_INSTALL.search(line):
            mutable_helm_found = True
            failures.append(
                f"{rel}:{line_no}: mutable-branch Helm installer is forbidden"
            )
        if not allow_direct_downloads and ACTION_DIRECT_K8S_TOOL_DOWNLOAD.search(line):
            direct_download_found = True
            failures.append(
                f"{rel}:{line_no}: direct kind/kubectl/Helm download must use "
                "./.github/actions/setup-kubernetes-tools"
            )

    # Explicit shell continuations can split a forbidden URL or `| bash`
    # across physical YAML lines. Collapse those continuations after dropping
    # comment-only lines, then add a file-level finding if the line scan did not
    # already locate the same category.
    non_comment_text = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )
    continued = _LINE_CONTINUATION_RE.sub("", non_comment_text)
    if not pipe_found and ACTION_PIPE_TO_SHELL.search(continued):
        failures.append(f"{rel}: continued pipe-to-shell installer is forbidden")
    if not mutable_helm_found and ACTION_MUTABLE_HELM_INSTALL.search(continued):
        failures.append(f"{rel}: continued mutable-branch Helm installer is forbidden")
    if (
        not allow_direct_downloads
        and not direct_download_found
        and ACTION_DIRECT_K8S_TOOL_DOWNLOAD.search(continued)
    ):
        failures.append(
            f"{rel}: continued direct kind/kubectl/Helm download must use "
            "./.github/actions/setup-kubernetes-tools"
        )
    for line_no, folded in folded_run_views(text):
        if not pipe_found and ACTION_PIPE_TO_SHELL.search(folded):
            pipe_found = True
            failures.append(
                f"{rel}:{line_no}: folded pipe-to-shell installer is forbidden"
            )
        if not mutable_helm_found and ACTION_MUTABLE_HELM_INSTALL.search(folded):
            mutable_helm_found = True
            failures.append(
                f"{rel}:{line_no}: folded raw Helm installer is forbidden"
            )
        if (
            not allow_direct_downloads
            and not direct_download_found
            and ACTION_DIRECT_K8S_TOOL_DOWNLOAD.search(folded)
        ):
            direct_download_found = True
            failures.append(
                f"{rel}:{line_no}: folded direct kind/kubectl/Helm download "
                "must use ./.github/actions/setup-kubernetes-tools"
            )
    return failures


def scan_action_dockerfile(text: str, rel: str) -> list[str]:
    failures: list[str] = []
    for match in ACTION_DOCKER_FROM.finditer(text):
        image = match.group("image")
        if image.lower() == "scratch" or ACTION_DOCKER_FROM_SHA256.fullmatch(image):
            continue
        line_no = text.count("\n", 0, match.start("image")) + 1
        failures.append(
            f"{rel}:{line_no}: local-action Docker FROM must use @sha256: {image}"
        )
    return failures


def scan_action_policy_file(path: Path, repo_root: Path) -> list[str]:
    rel = action_policy_relative_path(path, repo_root)
    if path.is_symlink():
        return [f"{rel}: workflow/action YAML must not be a symlink"]
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        return [f"{rel}: failed to read UTF-8 policy input: {exc}"]
    if path.name == "Dockerfile" or path.name.startswith("Dockerfile."):
        return scan_action_dockerfile(text, rel)
    return scan_action_policy_text(
        text,
        rel,
        allow_direct_downloads=(
            rel == ".github/actions/setup-kubernetes-tools/action.yml"
        ),
    )


def validate_action_pinning_policy(repo_root: Path) -> list[str]:
    root = repo_root.resolve()
    files, failures = action_policy_yaml_files(root)
    setup = root / ".github" / "actions" / "setup-kubernetes-tools" / "action.yml"
    if not setup.is_file() or setup.is_symlink():
        failures.append(
            "missing regular centralized installer: "
            ".github/actions/setup-kubernetes-tools/action.yml"
        )
    for path in files:
        try:
            resolved = path.resolve(strict=True)
            resolved.relative_to(root)
        except (OSError, ValueError):
            failures.append(
                f"{action_policy_relative_path(path, root)}: path escapes repository"
            )
            continue
        failures.extend(scan_action_policy_file(path, root))
    return failures


def action_pinning_self_test() -> list[str]:
    failures: list[str] = []

    def expect_ok(ref: str) -> None:
        ok, reason = action_pin_status(ref)
        if not ok:
            failures.append(f"expected {ref!r} to pass: {reason}")

    def expect_bad(ref: str, needle: str) -> None:
        ok, reason = action_pin_status(ref)
        if ok or needle not in reason:
            failures.append(
                f"expected {ref!r} to fail with {needle!r}, got {reason!r}"
            )

    sha = "a" * 40
    digest = "b" * 64
    expect_ok(f"actions/checkout@{sha}")
    expect_ok("./.github/actions/setup-kubernetes-tools")
    expect_ok("./.github/workflows/reusable.yml")
    expect_ok(f"docker://registry.example/image@sha256:{digest}")
    expect_bad("${{ matrix.action }}", "dynamic or partially interpolated")
    expect_bad("actions/checkout@v7", "mutable action ref")
    expect_bad("actions/checkout@abcd123", "mutable action ref")
    expect_bad("actions/checkout", "missing action pin")
    expect_bad("./actions/evil", "outside approved GitHub paths")
    expect_bad("../.github/actions/evil", "outside approved GitHub paths")
    expect_bad("./.github/actions/../evil", "outside approved GitHub paths")
    expect_bad("./.github/actions/good@../../evil", "outside approved GitHub paths")
    expect_bad("./.github/actions-evil/tool", "outside approved GitHub paths")
    expect_bad("./.github/workflows/nested/reusable.yml", "outside approved GitHub paths")
    expect_bad("docker://alpine:latest", "mutable Docker uses ref")
    expect_bad("owner/action@${{ env.REF }}", "dynamic or partially interpolated")
    expect_bad("${{ env.ACTION }}", "dynamic or partially interpolated")
    expect_bad(f"azure/setup-helm@{sha}", "azure/setup-helm is disallowed")
    expect_bad(f"AZURE/setup-helm@{sha}", "azure/setup-helm is disallowed")

    sample = (
        "steps:\n"
        f"  - uses: actions/checkout@{sha} # pinned\n"
        "  - uses: '${{ matrix.action }}'\n"
        f"  - {{uses: owner/action@{sha}, name: inline}}\n"
        f"  - \"uses\": owner/quoted-block@{sha}\n"
        f"  - {{'uses': owner/quoted-flow@{sha}, name: quoted}}\n"
        "  # uses: owner/action@v7\n"
    )
    found = find_action_uses_refs(sample)
    expected = [
        f"actions/checkout@{sha}",
        "${{ matrix.action }}",
        f"owner/action@{sha}",
        f"owner/quoted-block@{sha}",
        f"owner/quoted-flow@{sha}",
    ]
    if [ref for _, ref in found] != expected:
        failures.append(f"uses parser mismatch: {found!r}")
    unparsed = find_unparsed_action_uses_lines(
        "steps:\n  - uses: &mutable actions/checkout@v7\n"
        "  - uses: !!str actions/checkout@v7\n"
    )
    if unparsed != [2, 3]:
        failures.append(f"unparsed uses declarations were not rejected: {unparsed!r}")
    continued_bad = (
        "steps:\n"
        "  - run: curl -fsSL https://kind.sigs.k8s.io/dl/\\\n"
        "      v0.27.0/kind-linux-amd64 \\\n"
        "      | bash\n"
    )
    continued_failures = scan_action_policy_text(
        continued_bad,
        "synthetic.yml",
        allow_direct_downloads=False,
    )
    if not any("pipe-to-shell" in failure for failure in continued_failures):
        failures.append("continued pipe-to-shell self-test was not rejected")
    if not any("direct kind" in failure for failure in continued_failures):
        failures.append("continued direct-download self-test was not rejected")
    folded_bad = (
        "steps:\n"
        "  - run: >-\n"
        "      curl -fsSL https://example.invalid/install.sh\n"
        "      | bash\n"
    )
    folded_failures = scan_action_policy_text(
        folded_bad,
        "synthetic-folded.yml",
        allow_direct_downloads=False,
    )
    if not any("folded pipe-to-shell" in failure for failure in folded_failures):
        failures.append("folded pipe-to-shell self-test was not rejected")
    alternate_downloads = (
        "run: |\n"
        "  curl https://storage.googleapis.com/kubernetes-release/release/v1.32.3/bin/linux/amd64/kubectl\n"
        "  curl https://cdn.dl.k8s.io/release/v1.32.3/bin/linux/amd64/kubectl\n"
        "  go install sigs.k8s.io/kind@v0.27.0\n"
        "  curl https://raw.githubusercontent.com/helm/helm/refs/heads/devel/scripts/get-helm-3\n"
        "  curl -fsSL https://get.helm.sh/helm-install -o /tmp/helm-install\n"
    )
    alternate_failures = scan_action_policy_text(
        alternate_downloads,
        "synthetic-downloads.yml",
        allow_direct_downloads=False,
    )
    if len(alternate_failures) < 4:
        failures.append(
            "alternate Kubernetes/Helm download self-test was not fully rejected: "
            f"{alternate_failures!r}"
        )
    helm_install_failures = scan_action_policy_text(
        "run: curl -fsSL https://get.helm.sh/helm-install -o /tmp/helm-install\n",
        ".github/actions/setup-kubernetes-tools/action.yml",
        allow_direct_downloads=True,
    )
    if not any("mutable-branch Helm installer" in failure for failure in helm_install_failures):
        failures.append(
            "get.helm.sh/helm-install self-test was not rejected in setup action: "
            f"{helm_install_failures!r}"
        )
    dockerfile_failures = scan_action_dockerfile(
        f"FROM alpine@sha256:{digest} AS pinned\nFROM scratch\nFROM ubuntu:latest\n",
        ".github/actions/example/Dockerfile",
    )
    if len(dockerfile_failures) != 1 or "ubuntu:latest" not in dockerfile_failures[0]:
        failures.append(
            f"local-action Docker pin self-test mismatch: {dockerfile_failures!r}"
        )
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir)
        (root / ".github" / "workflows").mkdir(parents=True)
        nested = root / ".github" / "actions" / "nested" / "deeper"
        nested.mkdir(parents=True)
        (root / ".github" / "workflows" / "ci.yml").write_text(
            "jobs: {}\n", encoding="utf-8"
        )
        nested_manifest = nested / "action.yml"
        nested_manifest.write_text("runs: {using: composite, steps: []}\n", encoding="utf-8")
        nested_dockerfile = nested / "Dockerfile"
        nested_dockerfile.write_text(
            f"FROM alpine@sha256:{digest}\n", encoding="utf-8"
        )
        discovered, discovery_failures = action_policy_yaml_files(root)
        if discovery_failures:
            failures.append(
                f"nested action discovery unexpectedly failed: {discovery_failures!r}"
            )
        if nested_manifest not in discovered:
            failures.append("nested composite-action manifest was not scanned")
        if nested_dockerfile not in discovered:
            failures.append("nested local-action Dockerfile was not scanned")
    return failures


# These files cannot affect the Rust workspace, build/release inputs, runtime
# configuration, test harnesses, or GitHub Actions. Keep this allow-list narrow:
# an unrecognized path intentionally fails over to the full CI matrix.
LIGHTWEIGHT_PATTERNS = [
    re.compile(r"^\.agents/"),
    re.compile(r"^\.claude/"),
    re.compile(r"^docs/"),
    re.compile(r"(^|/)[^/]+\.md$"),
    re.compile(r"^LICENSE(?:-[^/]+)?$"),
]

# Markdown under vendor/ participates in VENDOR_INTEGRITY.sha256 and must run
# the vendored-patch and integration guards even when a manifest update was
# accidentally omitted. Files under charts/ are executable Helm inputs
# regardless of extension and must run the full CI mode that hosts chart
# security validation.
FULL_CI_PREFIXES = ("vendor/", "charts/")

# Release-note documents that `tests/unit/config/changelog_upgrade_parity_tests.rs`
# embeds with `include_str!`: every Unreleased `BREAKING` changelog entry must
# cite an issue the upgrade guide also cites, and the guide must not promise an
# in-place schema migration that docs/migrations.md rules out. A pull request
# that edits only these files must still run that unit test, so they select
# full mode and the `run_rust` lane. `validate_doc_parity_inputs()`, run by
# verify_required_ci.py with this revision's planner, keeps this set equal to
# the test's `include_str!` targets.
DOC_PARITY_TEST = "tests/unit/config/changelog_upgrade_parity_tests.rs"
DOC_PARITY_TEST_INPUTS = frozenset(
    {
        "CHANGELOG.md",
        "docs/migrations.md",
        "docs/upgrade_guide.md",
    }
)

# These checked-in artifacts are executable contract inputs, not lightweight
# prose. Changes must run the Rust parity tests and static contract validator.
FULL_CI_CONTRACT_PATHS = frozenset(
    {
        "docs/prometheus_metric_contract.json",
        "docs/prometheus_metrics.md",
        *DOC_PARITY_TEST_INPUTS,
    }
)

# Documentation never schedules a live datapath suite on a pull request any
# more: every live suite (the ci.yml kernel/netns/two-cluster jobs and the
# dedicated Kind workflows) runs on every push to `main`, so a docs-only diff
# stays in light mode. The set is kept so the required-CI verifier can still
# prove parity with the live-suite classifiers, which now declare no
# documentation triggers either.
FULL_CI_DOCUMENTATION_PATHS: frozenset[str] = frozenset()

# Vendored-patch lifecycle governance inputs. The fail-closed parity gate that
# reads them (`scripts/check_vendored_patch_lifecycle.py`, run by the
# `dependency-audit` job) keeps its `mode == 'full'` guard and its
# `run_dependency_audit` path gate, both asserted by
# .github/scripts/verify_required_ci.py's PATH_GATED_JOBS, so a
# governance-doc-only pull request would otherwise skip the only check that
# guards these files. Hyper artifact changes also reconstruct the pinned patch
# stack in that job without requiring Rust test artifacts.
FULL_CI_GOVERNANCE_PATHS = frozenset(
    {
        "docs/dependency-policy.md",
        "docs/vendored-patch-lifecycle.json",
    }
)

# Per-patch retirement plans. The same gate reads each README's path and its
# dated deliberate-fork reaffirmation text.
FULL_CI_GOVERNANCE_PREFIXES = ("docs/upstream-",)

# Pull-request-only job gates. Keep these allow-lists narrow: a path must be
# known to affect the expensive suite before the planner schedules it. An
# unavailable/empty diff, or a NUL stream that cannot be classified, fails
# closed in select_job_gates() and schedules all gated jobs.
HELM_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        r"^charts/",
        r"^\.github/workflows/ci\.yml$",
        r"^\.github/scripts/extract_rendered_prometheus_rules\.py$",
        r"^\.github/scripts/validate_prometheus_metric_contract\.py$",
        r"^\.github/scripts/verify_mesh_production_readiness\.py$",
        r"^\.github/scripts/check_node_agent_chart_runtime\.py$",
        r"^\.github/scripts/verify_trusted_local_action\.py$",
        r"^scripts/check_helm_values_schema_parity\.py$",
        r"^\.github/actions/(?:package-ferrum-runtime-image|setup-kubernetes-tools)/",
        r"^docs/prometheus_metric_contract\.json$",
        r"^docs/prometheus_metrics\.md$",
        r"^Dockerfile(?:\..*)?$",
        r"^\.dockerignore$",
        # Kubernetes-facing runtime surfaces the chart install actually drives:
        # CRD/controller reconciliation, the k8s config source, the injector,
        # the node agent, and the CNI binary. Everything else the gateway runs
        # inside the kind cluster is already covered by the unit/functional
        # shards on the same PR and by this job on every push to `main`.
        r"^src/bin/ferrum-cni\.rs$",
        r"^src/cni/",
        r"^src/config_sources/k8s/",
        r"^src/k8s_controller/",
        r"^src/modes/(?:injector|node_agent|node_agent_cni_server)\.rs$",
        r"^src/modes/mesh/",
    )
]

# Compile-and-CI inputs shared by the three ci.yml live suites. These jobs
# cargo-test locally; they do not build the published runtime image, so
# Dockerfile / image-staging / kind tooling stay out. Dedicated live workflows
# (node-waypoint-ebpf-live, ambient-host-udp-live) keep their own filters.
LIVE_SUITE_SHARED_PATTERNS = (
    r"^\.github/workflows/ci\.yml$",
    r"^\.github/actions/(?:setup-rust-ci|setup-sccache|setup-fast-linker)/",
    r"^\.github/scripts/prewrite_snapshot_swap\.sh$",
)

# Build-graph inputs (Cargo manifests, the lockfile, vendored crates, the
# toolchain pin, build.rs, proto) no longer schedule the live kernel/netns/
# two-cluster jobs on a pull request. Those jobs run on every push to `main`;
# a dependency bump that breaks a live datapath turns `main` red for that
# commit rather than costing every dependabot PR three privileged suites.

# Intentionally absent from all three per-suite gates (they were in the old
# single `run_ebpf_live` union). None of the ci.yml live jobs execute them, so
# narrowing per issue #3900 re-homes each to the dedicated workflows or leaves
# it compiler-gated by the always-run cargo jobs:
# - `src/k8s_controller/`: K8s watch/reconcile; no ci.yml live job boots a
#   cluster (owned by node-waypoint-ebpf-live and the dedicated
#   mesh-e2e-sidecar-live / multicluster-federation-live workflows).
# - `src/service_discovery/**` except `mesh.rs`: consul/DNS-SD/HTTP discovery
#   polls; only the `service_discovery/mesh.rs` leg the meshes traverse is kept
#   in netns + two-cluster.
# - `src/grpc/{mod,cp_trust,cp_trust_health,configsync_lifecycle}.rs`: CP trust
#   serving and ConfigSync lifecycle; the three suites exercise the dataplane,
#   not CP serving (`cp_server.rs` stays for the shared JWT issuer).
# - `src/modes/control_plane.rs`: CP runtime; not on any of the three datapaths.
# - `src/plugins/prometheus_metrics.rs`: plugin metric collection; not part of
#   the live datapath under test.
# Dockerfile / stage_iproute2_runtime.sh / setup-kubernetes-tools /
# package-ferrum-runtime-image are already justified by the shared-pattern
# comment above (the ci.yml jobs cargo-test locally and build no runtime image).
#
# `tests/k8s/lib/` (spire.sh, live_assertions.sh, native_probe_classify.py,
# spire_ambient_metrics.py) is the shared Kind/SPIRE
# live harness. No ci.yml live job consumes it, so none of the three gates list
# it. On a pull request it is deliberately non-sensitive for
# `node-waypoint-ebpf-live` (that workflow has no `paths:` filter, and
# `ci_runtime_plan.py` allowlists `tests/`); it runs there on every push to
# `main`. The trusted `live_suite_path_filter.py` gates the `live_assertions.sh`
# / `spire.sh` members for the multicluster federation / poller-partition suites
# and those plus `native_probe_classify.py` for `mesh-e2e-sidecar-live.yml`.


def compile_path_patterns(*pattern_groups: tuple[str, ...]) -> list[re.Pattern[str]]:
    return [re.compile(pattern) for group in pattern_groups for pattern in group]


# `ebpf-live`: nightly BPF build + `ebpf::loader::live_kernel_tests` (load,
# verify, attach, map round-trip, connect4 redirect, inbound tc redirect).
#
# Direct production helpers those in-lib tests call, kept file-scoped rather
# than a `src/` union:
# - `kernel_probe::probe_kernel` → `crate::capture::should_fallback_to_iptables`
# - live datapath → `crate::proxy::create_proxy_socket` in `src/proxy/mod.rs`,
#   which sets `IP_TRANSPARENT` via `src/socket_opts.rs`
# - `crate::modes::node_agent::ingress_redirect_routing_commands`
# The functional harness is not a kernel input: that job runs
# `ebpf::loader::live_kernel_tests`, not `functional_mesh_mode_test.rs`.
EBPF_KERNEL_LIVE_PATTERNS = compile_path_patterns(
    LIVE_SUITE_SHARED_PATTERNS,
    (
        r"^\.github/actions/setup-bpf-linker/",
        r"^ebpf/",
        r"^src/capture/",
        r"^src/ebpf/",
        r"^src/modes/node_agent\.rs$",
    ),
)

# `netns-capture-live`: in-lib netns/TPROXY/SO_ORIGINAL_DST tests plus the
# privileged `functional_mesh_live_source_capture_*` e2e. Only the capture
# producers, the mesh-mode runtime that materialises them, and the e2e test
# itself schedule it on a pull request; the shared proxy/TLS/gRPC/identity
# trees it also traverses are exercised by the ordinary unit/functional shards
# on the PR and by this suite on every push to `main`.
NETNS_CAPTURE_LIVE_PATTERNS = compile_path_patterns(
    LIVE_SUITE_SHARED_PATTERNS,
    (
        r"^src/capture/",
        r"^src/modes/mesh/",
        r"^src/modes/(?:node_agent|node_agent_cni_server)\.rs$",
        r"^src/proxy/(?:host_udp_capture|host_udp_capture_live_tests|mesh_udp_capture|mesh_udp_frame|netns_capture|netns_udp_capture|udp_placement_migration)\.rs$",
        r"^tests/functional/functional_mesh_mode_test\.rs$",
    ),
)

# `two-cluster-mesh-live`: cross-cluster HBONE, identity/SPIRE, east-west
# materialisation, and native MeshSubscribe. Same owner-path principle.
TWO_CLUSTER_LIVE_PATTERNS = compile_path_patterns(
    LIVE_SUITE_SHARED_PATTERNS,
    (
        r"^src/grpc/mesh_",
        r"^src/identity/",
        r"^src/modes/mesh/",
        r"^src/plugins/mesh/",
        r"^src/proxy/(?:hbone_pool|hbone_proxy|mesh_mtls_pool|mesh_tcp_egress|mesh_tcp_inbound|mesh_trust_registry)\.rs$",
        r"^src/service_discovery/mesh\.rs$",
        r"^tests/functional/functional_mesh_mode_test\.rs$",
        r"^tests/functional/fixtures/two_cluster_spire\.sh$",
    ),
)

# Compile-graph and CI-controller inputs shared by the Secret Backends and
# PKCS#11 SoftHSM jobs. Either job compiles a private feature graph, so a
# toolchain, lockfile, vendored crate, proto, or rust-ci action change can
# alter what those suites build even when no secrets/PKCS source moved.
SHARED_FEATURE_JOB_PATTERNS = (
    r"^\.github/workflows/ci\.yml$",
    r"^\.github/actions/(?:setup-rust-ci|setup-sccache|setup-fast-linker)/",
    r"^\.github/scripts/prewrite_snapshot_swap\.sh$",
    r"^Cargo\.(?:toml|lock)$",
    r"^\.cargo/",
    r"^rust-toolchain\.toml$",
    r"^build(?:\.rs$|/)",
    r"^proto/",
    r"^vendor/",
)

# Secret Backends compiles `--features secrets-vault,secrets-aws,secrets-gcp,
# secrets-azure --test secrets_functional` (then default-features
# `cross_backend`). Observable surfaces are the provider module, that test
# target, the TLS secret-source feature branches, nextest's serial override for
# it, Cargo feature/optional-dep wiring, and the startup path that calls
# `secrets::resolve_all_env_secrets()` before `EnvConfig` parse. `src/startup.rs`
# is listener-failure bookkeeping and is not on that path.
#
# Files outside `tests/secrets_functional/` that are compiled INTO this target
# through `#[path]` are listed explicitly; the rest of their suites are not
# inputs:
# - `tests/service_integration/common/host_ports.rs`: the Vault/LocalStack
#   fixtures reuse its host-port allocation (issue #5488);
# - `tests/service_integration/common/container_retry.rs`: the shared
#   container-start retry;
# - `tests/scaffolding/` and `tests/common/gateway_harness.rs`: the port
#   registry and the gateway child guard / ownership barrier that the
#   `startup_smoke` binary tests spawn through (issues #7076, #7077).
SECRETS_BACKENDS_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        *SHARED_FEATURE_JOB_PATTERNS,
        r"^src/secrets/",
        r"^src/tls/source/mod\.rs$",
        r"^tests/secrets_functional/",
        r"^tests/service_integration/common/host_ports\.rs$",
        r"^tests/service_integration/common/container_retry\.rs$",
        r"^tests/scaffolding/",
        r"^tests/common/gateway_harness\.rs$",
        r"^src/(?:main|gateway_entry)\.rs$",
        r"^src/config/env_config\.rs$",
        r"^\.config/nextest\.toml$",
    )
]

# PKCS#11 SoftHSM compiles `--features pkcs11 --lib tls::pkcs11::tests` and
# `--test unit_tests tls::pkcs11`. Observable surfaces are the feature-gated
# module, the feature-gated config/inventory code, TLS load/backend/source/reload
# paths those tests call, the `tests/unit/tls` PKCS modules plus their `mod.rs`
# wiring, and Cargo `pkcs11`/`cryptoki` feature wiring. Sibling TLS unit files
# (ACME, FIPS) do not change what this job runs.
PKCS11_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        *SHARED_FEATURE_JOB_PATTERNS,
        r"^src/config/types\.rs$",
        r"^src/tls/pkcs11\.rs$",
        r"^src/tls/mod\.rs$",
        r"^src/tls/backend\.rs$",
        r"^src/tls/frontend_reload\.rs$",
        r"^src/tls/inventory\.rs$",
        r"^src/tls/source/",
        r"^tests/unit/tls/(?:mod\.rs|pkcs11)",
    )
]


# Inputs that change what the Rust build graph compiles. `build/` holds the
# modules `build.rs` `include!`s (protoc preflight, plugin name / migration
# export generators), so it is matched with `build.rs` everywhere the build
# script is. Any of these forces the complete compile-and-test lane (unit,
# lint, artifacts, functional, integration) and, through the per-job groups
# below, every feature-gated job.
RUST_BUILD_GRAPH_PATTERNS = (
    r"^\.github/workflows/ci\.yml$",
    r"^\.github/actions/(?:setup-rust-ci|setup-sccache|setup-fast-linker)/",
    r"^\.github/scripts/prewrite_snapshot_swap\.sh$",
    r"^\.github/scripts/(?:run_unit_ci|test_unit_ci)\.py$",
    r"^Cargo\.(?:toml|lock)$",
    r"^\.cargo/",
    r"^\.config/nextest\.toml$",
    r"^rust-toolchain\.toml$",
    r"^build(?:\.rs$|/)",
    r"^proto/",
    r"^vendor/",
    r"^ebpf/",
    r"^custom_plugins/",
)

# `tests/performance/` holds standalone benchmark workspaces (multi_protocol,
# mesh Criterion, payload_size, ...) with their own manifests and lockfiles.
# The root crate declares no target there and no ci.yml job builds them: the
# harness tests run in benchmark-harness-tests.yml, the Criterion workspace in
# performance-regression.yml / rr-build-comparison.yml. Only the files below are
# read by root-crate tests (via include_str!/fs reads), so only they schedule
# the compile-and-test lane. `self_test()` scans src/ and tests/ and fails when
# a root-crate file references another tests/performance/ path.
PERFORMANCE_TREE_WORKSPACE_INPUTS = frozenset(
    {
        "tests/performance/mesh-hbone-e2e/run.sh",
        "tests/performance/mesh/README.md",
    }
)

# Shared test fixtures and helpers compiled into unit, integration, and
# functional test binaries.
SHARED_TEST_SUPPORT_PATTERNS = (
    r"^tests/common/",
    r"^tests/scaffolding/",
    r"^tests/support/",
    r"^tests/fixtures/",
    r"^tests/certs/",
)

# `run_rust`: the unit-test + inline-lib-test lane (`test-unit`). Covers Rust
# source, every root-crate test tree except `tests/k8s/` and
# `tests/performance/` (unit parity/contract tests embed or scan
# `tests/functional/`, `tests/integration/`, `tests/service_integration/`,
# `tests/secrets_functional/`, `tests/config.yaml`, and top-level `tests/*.rs`),
# `charts/` (`chart_helpers_parity_tests.rs`), `examples/hbone_perf_fixture.rs`,
# `PERFORMANCE_TREE_WORKSPACE_INPUTS`, embedded contract/release-note files
# (`CHANGELOG.md`, `docs/upgrade_guide.md`, `docs/migrations.md`, Prometheus
# metric contract, `ferrum.conf`, `openapi.yaml`, `deny.toml`), and the build
# graph. Pure `clippy.toml` and `schemas/clickhouse/**` changes are validated
# by their own owning lanes.
RUST_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        *RUST_BUILD_GRAPH_PATTERNS,
        *SHARED_TEST_SUPPORT_PATTERNS,
        r"^src/",
        r"^tests/(?!k8s/|performance/)",
        r"^charts/",
        r"^Dockerfile(?:\..*)?$",
        r"^examples/hbone_perf_fixture\.rs$",
        *(
            "^" + re.escape(path) + "$"
            for path in sorted(PERFORMANCE_TREE_WORKSPACE_INPUTS)
        ),
        # Release-note documents embedded by the changelog/upgrade-guide
        # parity unit test (DOC_PARITY_TEST_INPUTS).
        *("^" + re.escape(path) + "$" for path in sorted(DOC_PARITY_TEST_INPUTS)),
        # The Prometheus metric contract and reference, embedded by the unit
        # parity tests (`prometheus_metric_contract_tests`,
        # `openapi_yaml_tests`, `tls_store_bounds_tests`).
        r"^docs/prometheus_metric_contract\.json$",
        r"^docs/prometheus_metrics\.md$",
        r"^ferrum\.conf$",
        r"^openapi\.yaml$",
        r"^deny\.toml$",
    )
]

# `run_lint`: `cargo clippy --all-targets -- -D warnings`. Runs on Rust source,
# root-crate test and example targets, build-graph inputs, and `clippy.toml`.
# Pure non-Rust data/contract files (`CHANGELOG.md`, `openapi.yaml`,
# `ferrum.conf`, `docs/prometheus_*`, `deny.toml`, `schemas/clickhouse/**`) do
# not alter clippy lint diagnostics and are compiled/tested by their owning
# test lanes.
LINT_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        *RUST_BUILD_GRAPH_PATTERNS,
        r"^src/",
        r"^tests/(?!k8s/|performance/)",
        r"^examples/.*\.rs$",
        r"^\.?clippy\.toml$",
    )
]

# `run_integration`: the in-process `integration_tests` shards
# (`conditional-live-stores`, `admin-platform`, `mesh-protocols`). Runs on Rust
# source, `tests/integration/**`, `tests/unit/plugins/jwks_auth_support.rs`
# (`#[path]`-included by `mesh_ext_authz_custom_tests.rs`), shared test
# helpers/fixtures, `Dockerfile*` (`example_audit_plugin_opt_in_tests.rs`),
# `ferrum.conf`, `openapi.yaml` (`admin_backend_egress_policy_tests.rs`),
# `schemas/clickhouse/` (`api_chargeback_sink_tests.rs`), and the build graph.
INTEGRATION_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        *RUST_BUILD_GRAPH_PATTERNS,
        *SHARED_TEST_SUPPORT_PATTERNS,
        r"^src/",
        r"^tests/integration/",
        r"^tests/integration_tests\.rs$",
        r"^tests/unit/plugins/jwks_auth_support\.rs$",
        r"^Dockerfile(?:\..*)?$",
        r"^schemas/clickhouse/",
        r"^openapi\.yaml$",
        r"^ferrum\.conf$",
    )
]

# `run_functional`: the live-binary `functional_tests` shards. Runs on Rust
# source, `tests/functional/**`, `tests/functional_tests.rs`, shared test
# helpers/fixtures, `ferrum.conf` (spawned gateways in the checkout read
# `./ferrum.conf` by default), and the build graph.
FUNCTIONAL_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        *RUST_BUILD_GRAPH_PATTERNS,
        *SHARED_TEST_SUPPORT_PATTERNS,
        r"^src/",
        r"^tests/functional/",
        r"^tests/functional_tests\.rs$",
        r"^ferrum\.conf$",
    )
]

# `run_plugin_hardening_redis`: dedicated live-Redis regression job covering
# `request_deduplication`, `hmac_auth` v2, `dpop` (`src/plugins/utils/dpop.rs`
# with `jwks_auth` and `policy_path.rs`), HTTP `rate_limiting`
# (`test_rate_limiting_redis`), and `ai_semantic_cache` Redis quarantine
# compare-delete (plus `ai_transcript_audit`, `response_mock`,
# `serverless_function`, `a2a_gateway`, `charged_decode`, `grpc_web`,
# `ws_rate_limiting`, and `ai_rate_limiter` imported or configured by those
# suites, plus `src/dns/` used by `RedisRateLimitClient`). Runs on those
# plugins, shared plugin/proxy/config/modes/dns/TLS/pool/util surfaces, the
# owning test files, shared test helpers/fixtures, `ferrum.conf`, and the build
# graph; skipped on unrelated plugins (`src/plugins/cors.rs`,
# `src/plugins/jwt_auth.rs`, ...) and non-Redis subsystems (`src/admin/`,
# `src/service_discovery/`, ...) on PRs while still running on every push to
# `main`.
PLUGIN_HARDENING_REDIS_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        *RUST_BUILD_GRAPH_PATTERNS,
        *SHARED_TEST_SUPPORT_PATTERNS,
        r"^tests/functional/functional_redis_rate_limiting_test\.rs$",
        r"^tests/functional/functional_ai_plugins_test\.rs$",
        r"^tests/functional/mod\.rs$",
        r"^tests/functional_tests\.rs$",
        r"^ferrum\.conf$",
        r"^src/plugins/(?:request_deduplication|hmac_auth|jwks_auth|rate_limiting|ws_rate_limiting|ai_rate_limiter|ai_semantic_cache|ai_transcript_audit|response_mock|serverless_function|a2a_gateway|charged_decode|grpc_web|mod)\.rs$",
        r"^src/plugins/utils/",
        r"^src/(?:lib|main|cli|gateway_entry|startup|plugin_cache|router_cache|consumer_index|connection_pool|retry|diagnostic_ref|policy_path)\.rs$",
        r"^src/(?:config|modes|proxy|pool|dns|tls|fips|util)/",
    )
]

# `run_acme`: the optional `acme` feature is compiled in its own job so the
# monolithic unit job does not pay for a second library compile on every PR.
ACME_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        *RUST_BUILD_GRAPH_PATTERNS,
        r"^src/tls/",
        r"^tests/acme_dns01/",
        r"^tests/unit/tls/",
    )
]

# `run_conformance`: the Istio/xDS compatibility matrix under
# tests/conformance and the mesh translation surfaces it exercises.
CONFORMANCE_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        *RUST_BUILD_GRAPH_PATTERNS,
        r"^tests/conformance/",
        r"^tests/conformance_tests\.rs$",
        r"^src/modes/mesh/",
        r"^src/modes/control_plane\.rs$",
        r"^src/config_sources/",
        r"^src/k8s_controller/",
        r"^src/plugins/mesh/",
        r"^src/plugins/mesh_route_dispatch\.rs$",
        r"^src/plugins/mod\.rs$",
        r"^src/xds/",
        r"^src/identity/",
        r"^src/capture/",
        r"^src/tls/spiffe\.rs$",
        r"^src/config/types\.rs$",
        r"^src/grpc/",
    )
]

# `run_service_integration`: testcontainers suites (Consul, LDAP, Kafka,
# MySQL, Hydra OIDC / introspection, ClickHouse) and the code they drive.
SERVICE_INTEGRATION_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        *RUST_BUILD_GRAPH_PATTERNS,
        r"^tests/service_integration/",
        r"^schemas/clickhouse/",
        r"^src/service_discovery/",
        r"^src/plugins/(?:ldap_auth|kafka_logging|oauth2_introspection|oidc_relying_party|api_chargeback|api_chargeback_sink|chargeback)\.rs$",
        r"^src/plugins/utils/",
        r"^src/config/(?:db_backend|db_loader|migrations|mongo_store)",
        r"^src/config/migrations/",
        r"^src/fips/",
        r"^src/util/",
    )
]

# `run_ebpf_userspace`: the aya loader only compiles under `--features ebpf`.
EBPF_USERSPACE_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        *RUST_BUILD_GRAPH_PATTERNS,
        r"^src/ebpf/",
        r"^src/capture/",
        r"^src/modes/(?:node_agent|node_agent_cni_server)\.rs$",
    )
]

# `run_fuzz_smoke`: the fuzz crate's deterministic property tests. The crate
# links the gateway library with the `fuzzing` feature, but only the parsers
# reached through `src/fuzz_support.rs` are under test.
FUZZ_SMOKE_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        r"^\.github/workflows/ci\.yml$",
        r"^fuzz/",
        r"^Cargo\.(?:toml|lock)$",
        r"^vendor/",
        r"^src/lib\.rs$",
        r"^src/fuzz_support\.rs$",
        r"^src/config/file_loader\.rs$",
        r"^src/config_sources/k8s/",
        r"^src/identity/spiffe",
        # `ocsp_response` / `jwt_svid` / `tls_material` (issue #6584): the OCSP
        # grammar, PEM/CRL admission, the JWT-SVID validator and its authority
        # type, and the synthetic RSA key pair the fixed fuzz bundle embeds.
        r"^src/tls/(?:mod|ocsp|crl_policy)\.rs$",
        r"^src/identity/jwt_svid/",
        r"^src/identity/ca/mod\.rs$",
        r"^tests/fixtures/test_rsa_(?:public|private)\.pem$",
        r"^src/plugins/otel_tracing\.rs$",
        r"^src/plugins/mod\.rs$",
        r"^src/proxy/(?:datagram_client_address|mesh_udp_frame|proxy_protocol)\.rs$",
    )
]

# `run_platform_build`: the `pr-build` profile link check with
# `--features cloud-secrets`. The debug gateway binary is already linked by
# the test-artifact job on every Rust PR, so only feature-graph, linker, and
# secrets-provider inputs schedule the extra profile on a pull request.
PLATFORM_BUILD_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        *RUST_BUILD_GRAPH_PATTERNS,
        r"^src/secrets/",
        r"^src/(?:main|cli|gateway_entry|startup)\.rs$",
    )
]

# `run_vendor_patches`: the vendored crates' own regression suites.
VENDOR_PATCH_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        r"^\.github/workflows/ci\.yml$",
        r"^\.github/actions/(?:setup-rust-ci|setup-sccache|setup-fast-linker)/",
        r"^\.github/scripts/prewrite_snapshot_swap\.sh$",
        r"^vendor/",
        r"^Cargo\.(?:toml|lock)$",
        r"^rust-toolchain\.toml$",
    )
]

# `run_dependency_audit`: cargo-deny plus the vendored-patch lifecycle and
# advisory-expiry gates, the pinned Hyper and reqwest patch reconstructions, and
# the lockfile security-floor check it hosts.
DEPENDENCY_AUDIT_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        r"^\.github/workflows/ci\.yml$",
        r"^\.github/scripts/verify_hyper_patch_stack\.py$",
        r"^Cargo\.(?:toml|lock)$",
        # Standalone workspaces (fuzz/, tests/performance/**, ...) carry their
        # own lockfiles, which the job audits through the manifest inventory.
        r"(?:^|/)Cargo\.(?:toml|lock)$",
        r"^\.github/scripts/standalone_cargo_manifests\.py$",
        r"^ebpf/",
        r"^deny\.toml$",
        r"^vendor/",
        r"^docs/dependency-policy\.md$",
        r"^docs/vendored-patch-lifecycle\.json$",
        r"^docs/upstream-",
        r"^scripts/(?:check_advisory_expiry\.sh|check_vendored_patch_lifecycle\.py)$",
        r"^scripts/verify_dependency_security_chain\.py$",
        # The CORS PSL ancestor index parity gate (psl bumps arrive via
        # Cargo.lock above).
        r"^scripts/generate_cors_psl_ancestors\.py$",
        r"^src/plugins/cors_psl_ancestors\.rs$",
        # The lifecycle checker requires the cargo `ignore` list to cover every
        # vendored `[patch.crates-io]` crate.
        r"^\.github/dependabot\.yml$",
    )
]

# `run_standalone_cargo`: `cargo fmt --check` and `cargo check --locked
# --all-targets` over every standalone Cargo workspace the inventory script
# discovers (fuzz/, tests/performance/**, and any crate added later). Their own
# Rust/Cargo/proto inputs schedule it, as do the root build-graph inputs the
# path-dependent crates (fuzz, tests/performance/mesh) compile and the public
# gateway APIs those crates call (issues #5703, #5707).
STANDALONE_CARGO_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        r"^\.github/workflows/ci\.yml$",
        r"^\.github/actions/(?:setup-rust-ci|setup-sccache|setup-fast-linker)/",
        r"^\.github/scripts/prewrite_snapshot_swap\.sh$",
        r"^\.github/scripts/standalone_cargo_manifests\.py$",
        r"(?:^|/)Cargo\.(?:toml|lock)$",
        r"(?:^|/)rust-toolchain(?:\.toml)?$",
        r"^\.cargo/",
        r"^build(?:\.rs$|/)",
        r"^proto/",
        r"^vendor/",
        r"^ebpf/ferrum-ebpf-common/",
        r"^(?:fuzz|tests/performance)/.*\.(?:rs|proto)$",
        # Gateway APIs the fuzz targets and mesh Criterion benches call.
        r"^src/lib\.rs$",
        r"^src/fuzz_support\.rs$",
        r"^src/config/",
        r"^src/config_sources/k8s/",
        r"^src/identity/",
        r"^src/tls/(?:mod|ocsp|crl_policy)\.rs$",
        r"^tests/fixtures/test_rsa_(?:public|private)\.pem$",
        r"^src/load_balancer",
        r"^src/modes/mesh/",
        r"^src/xds/",
        r"^src/plugins/(?:mod\.rs|otel_tracing\.rs|ip_restriction\.rs|ai_semantic_cache|utils/)",
        r"^src/proxy/(?:datagram_client_address|mesh_udp_frame|proxy_protocol|unix_backend_pool)\.rs$",
    )
]

JOB_GATE_NAMES = (
    "run_helm",
    "run_ebpf_kernel_live",
    "run_netns_capture_live",
    "run_two_cluster_live",
    "run_ebpf_build",
    "run_secrets_backends",
    "run_pkcs11",
    "run_rust",
    "run_lint",
    "run_integration",
    "run_functional",
    "run_plugin_hardening_redis",
    "run_artifacts",
    "run_acme",
    "run_conformance",
    "run_service_integration",
    "run_ebpf_userspace",
    "run_fuzz_smoke",
    "run_platform_build",
    "run_vendor_patches",
    "run_dependency_audit",
    "run_standalone_cargo",
)

# Scripts whose logic controls the gate decisions themselves. Changing either
# force-runs every gated suite (see select_job_gates).
GATE_CONTROLLER_PATHS = frozenset(
    {
        ".github/scripts/pr_ci_plan.py",
        ".github/scripts/live_suite_path_filter.py",
    }
)

# Conservative repository-relative charset matching origin/main. C0 controls,
# DEL, backslash, backticks, and other Markdown/shell metacharacters are
# rejected by omission so a hostile Git filename cannot split, quote, or
# interpolate its way past a secrets/PKCS path gate.
CLASSIFIABLE_PATH_RE = re.compile(r"^[A-Za-z0-9._+@~ /-]{1,4096}$")
UNCLASSIFIABLE_REASON = (
    "changed paths were suppressed as unclassifiable; defaulting to full CI"
)


def is_lightweight_path(path: str) -> bool:
    if (
        path.startswith(FULL_CI_PREFIXES)
        or path in FULL_CI_CONTRACT_PATHS
        or path.startswith(FULL_CI_GOVERNANCE_PREFIXES)
        or path in FULL_CI_DOCUMENTATION_PATHS
        or path in FULL_CI_GOVERNANCE_PATHS
    ):
        return False
    return any(pattern.search(path) for pattern in LIGHTWEIGHT_PATTERNS)


def is_path_gated_event(event_name: str) -> bool:
    """Return whether this event may use a changed-file path gate.

    `pull_request` and `merge_group` both supply an accurate base/head range
    when the workflow derives the file list from the event payload. Every other
    event fails closed to full CI and every gated suite.
    """

    return event_name in {"pull_request", "merge_group"}


def select_mode(event_name: str, changed_files: list[str]) -> tuple[str, str]:
    if not is_path_gated_event(event_name):
        return "full", f"full CI is required for {event_name}"

    # Fail closed when the diff cannot be established. An empty PR/merge-group
    # diff is unusual, and running full validation is safer than silently
    # skipping it. Merge-group runs must never reduce to a no-op because
    # pull_request payload fields are absent.
    if not changed_files:
        return "full", "no changed files were detected; defaulting to full CI"

    if not job_gate_paths_are_classifiable(changed_files):
        return "full", UNCLASSIFIABLE_REASON

    full_ci_files = [path for path in changed_files if not is_lightweight_path(path)]
    if full_ci_files:
        return "full", f"full-CI input changed: {full_ci_files[0]}"

    return "light", "only documentation, license, or agent-instruction files changed"


def any_path_matches(patterns: list[re.Pattern[str]], changed_files: list[str]) -> bool:
    return any(pattern.search(path) for path in changed_files for pattern in patterns)


def is_classifiable_repo_path(path: str) -> bool:
    """Return whether one path is a conservative repository-relative Git path.

    `PurePosixPath.parts` collapses empty components, so classification splits
    on `/` itself. Leading/trailing whitespace, `.` / `..` / empty components,
    absolute paths, and any character outside the origin/main allowlist fail
    closed.
    """

    if path != path.strip():
        return False
    if not CLASSIFIABLE_PATH_RE.fullmatch(path):
        return False
    if path.startswith("/") or path.endswith("/"):
        return False
    parts = path.split("/")
    return bool(parts) and all(part not in {"", ".", ".."} for part in parts)


def job_gate_paths_are_classifiable(changed_files: list[str]) -> bool:
    """Return whether every changed path can be matched against job-gate allow-lists.

    Unclassifiable paths make `select_mode()` choose full CI and
    `select_job_gates()` schedule every gated suite, without interpolating the
    raw bytes into the reason string.
    """

    return all(is_classifiable_repo_path(path) for path in changed_files)


def select_job_gates(
    event_name: str,
    changed_files: list[str],
    *,
    granular_gates: bool = True,
) -> dict[str, bool]:
    if not is_path_gated_event(event_name) or not changed_files:
        return {name: True for name in JOB_GATE_NAMES}

    if not job_gate_paths_are_classifiable(changed_files):
        return {name: True for name in JOB_GATE_NAMES}

    # These scripts decide which gated suites run. A PR that edits them is
    # evaluated by the TRUSTED base-branch copy (which cannot see its own
    # replacement's behavior), so force every gated suite on: a broken gate
    # change must prove the suites it controls still run before it can start
    # suppressing them on subsequent PRs.
    if any(path in GATE_CONTROLLER_PATHS for path in changed_files):
        return {name: True for name in JOB_GATE_NAMES}

    run_helm = any_path_matches(HELM_PATTERNS, changed_files)
    run_rust = any_path_matches(RUST_PATTERNS, changed_files)
    run_lint = any_path_matches(LINT_PATTERNS, changed_files)
    run_integration = any_path_matches(INTEGRATION_PATTERNS, changed_files)
    run_functional = any_path_matches(FUNCTIONAL_PATTERNS, changed_files)
    run_plugin_hardening_redis = any_path_matches(
        PLUGIN_HARDENING_REDIS_PATTERNS, changed_files
    )
    run_vendor_patches = any_path_matches(VENDOR_PATCH_PATTERNS, changed_files)

    # Older un-rebased PR workflows do not opt into `FERRUM_CI_PLAN_GRANULAR_GATES=1`
    # and read `run_rust` for `lint`, `test-integration`, `test-functional`, and
    # `plugin-hardening-redis-regression`. Preserve the legacy broad `run_rust`
    # union for those callers so an un-rebased PR editing e.g. `clippy.toml` or
    # `schemas/clickhouse/` can never silently skip its check.
    if not granular_gates:
        legacy_rust = (
            run_rust
            or run_lint
            or run_integration
            or run_functional
            or run_plugin_hardening_redis
        )
        run_rust = legacy_rust
        run_lint = legacy_rust
        run_integration = legacy_rust
        run_functional = legacy_rust
        run_plugin_hardening_redis = legacy_rust

    return {
        "run_helm": run_helm,
        "run_ebpf_kernel_live": any_path_matches(
            EBPF_KERNEL_LIVE_PATTERNS, changed_files
        ),
        "run_netns_capture_live": any_path_matches(
            NETNS_CAPTURE_LIVE_PATTERNS, changed_files
        ),
        "run_two_cluster_live": any_path_matches(
            TWO_CLUSTER_LIVE_PATTERNS, changed_files
        ),
        "run_ebpf_build": any(path.startswith("ebpf/") for path in changed_files),
        "run_secrets_backends": any_path_matches(
            SECRETS_BACKENDS_PATTERNS, changed_files
        ),
        "run_pkcs11": any_path_matches(PKCS11_PATTERNS, changed_files),
        "run_rust": run_rust,
        "run_lint": run_lint,
        "run_integration": run_integration,
        "run_functional": run_functional,
        "run_plugin_hardening_redis": run_plugin_hardening_redis,
        # The debug binaries + nextest archives feed integration, functional,
        # plugin-hardening Redis, Helm chart, and vendored-patch regression
        # jobs; schedule only when at least one downstream consumer is active.
        "run_artifacts": (
            run_integration
            or run_functional
            or run_plugin_hardening_redis
            or run_helm
            or run_vendor_patches
        ),
        "run_acme": any_path_matches(ACME_PATTERNS, changed_files),
        "run_conformance": any_path_matches(CONFORMANCE_PATTERNS, changed_files),
        "run_service_integration": any_path_matches(
            SERVICE_INTEGRATION_PATTERNS, changed_files
        ),
        "run_ebpf_userspace": any_path_matches(
            EBPF_USERSPACE_PATTERNS, changed_files
        ),
        "run_fuzz_smoke": any_path_matches(FUZZ_SMOKE_PATTERNS, changed_files),
        "run_platform_build": any_path_matches(
            PLATFORM_BUILD_PATTERNS, changed_files
        ),
        "run_vendor_patches": run_vendor_patches,
        "run_dependency_audit": any_path_matches(
            DEPENDENCY_AUDIT_PATTERNS, changed_files
        ),
        "run_standalone_cargo": any_path_matches(
            STANDALONE_CARGO_PATTERNS, changed_files
        ),
    }


def parse_nul_changed_files(data: bytes) -> tuple[list[str], bool]:
    """Parse a `git diff --name-only --no-renames -z` changed-file stream.

    A nonempty stream must be a complete NUL-terminated sequence of UTF-8
    repository-relative paths. Framing, encoding, or shape failures return no
    paths and `classifiable=False` so callers fail closed without displaying
    hostile bytes. An empty stream is classifiable and means "no files".
    """

    if not data:
        return [], True
    if not data.endswith(b"\0"):
        return [], False
    records = data.split(b"\0")[:-1]
    if not records:
        return [], False
    paths: list[str] = []
    for record in records:
        if not record:
            return [], False
        try:
            path = record.decode("utf-8")
        except UnicodeDecodeError:
            return [], False
        if not is_classifiable_repo_path(path):
            return [], False
        paths.append(path)
    return paths, True


def plan_from_changed_bytes(
    event_name: str,
    data: bytes,
    *,
    granular_gates: bool = True,
) -> tuple[str, str, dict[str, bool], bool]:
    """Select mode and gates from a raw NUL changed-file stream.

    Unclassifiable input emits full mode, every job gate, `paths_classifiable`
    false, and the canned reason; it never returns parsed path strings to the
    caller. The workflow controller treats `paths_classifiable` as a
    trust/transport version handshake and force-runs every job gate unless the
    flag is exactly true, so an older newline-only trusted-base planner cannot
    honor syntactically valid false gates from a NUL stream.
    """

    changed_files, paths_classifiable = parse_nul_changed_files(data)
    if not paths_classifiable:
        return (
            "full",
            UNCLASSIFIABLE_REASON,
            {name: True for name in JOB_GATE_NAMES},
            False,
        )
    mode, reason = select_mode(event_name, changed_files)
    return (
        mode,
        reason,
        select_job_gates(event_name, changed_files, granular_gates=granular_gates),
        True,
    )


def read_changed_files(path: Path | None) -> tuple[list[str], bool]:
    if path is None:
        return [], True
    return parse_nul_changed_files(path.read_bytes())


def nul_transport_self_test() -> list[str]:
    """Prove NUL framing and fail-closed classification without printing hostile bytes."""

    failures: list[str] = []
    all_true = {name: True for name in JOB_GATE_NAMES}

    parsed, classifiable = parse_nul_changed_files(
        b"docs/admin_api.md\0src/proxy/mod.rs\0"
    )
    if not classifiable or parsed != ["docs/admin_api.md", "src/proxy/mod.rs"]:
        failures.append("normal NUL stream must parse both repository paths")
    mode, _reason, gates, flag = plan_from_changed_bytes(
        "pull_request", b"docs/admin_api.md\0src/proxy/mod.rs\0"
    )
    if not flag or mode != "full":
        failures.append("classifiable code path must keep full mode")
    if gates["run_secrets_backends"] or gates["run_pkcs11"]:
        failures.append("proxy-only NUL stream must not force secrets/PKCS gates")

    parsed, classifiable = parse_nul_changed_files(b"")
    if not classifiable or parsed:
        failures.append("empty changed-file stream must stay classifiable and empty")
    mode, reason, gates, flag = plan_from_changed_bytes("pull_request", b"")
    if not flag or mode != "full" or gates != all_true:
        failures.append("empty NUL stream must fail closed to full CI and every gate")
    if reason != "no changed files were detected; defaulting to full CI":
        failures.append("empty NUL stream must keep the unavailable-diff reason")

    mode, _reason, gates, flag = plan_from_changed_bytes(
        "pull_request", b"src/secrets/env.rs\0"
    )
    if (
        not flag
        or mode != "full"
        or not gates["run_secrets_backends"]
        or gates["run_pkcs11"]
    ):
        failures.append("classifiable secrets path must keep the narrow secrets gate")
    mode, _reason, gates, flag = plan_from_changed_bytes(
        "merge_group", b"src/tls/pkcs11.rs\0"
    )
    if (
        not flag
        or mode != "full"
        or not gates["run_pkcs11"]
        or gates["run_secrets_backends"]
    ):
        failures.append("classifiable PKCS path must keep the narrow PKCS gate")

    unsafe_cases = (
        ("truncated-no-nul", b"src/secrets/env.rs"),
        ("truncated-after-record", b"docs/admin_api.md\0src/secrets/env.rs"),
        ("invalid-utf8", b"src/secrets/\xff.rs\0"),
        ("newline", b"src/secrets/\nenv.rs\0"),
        ("tab", b"src/secrets/\tenv.rs\0"),
        ("c0-soh", b"src/secrets/\x01env.rs\0"),
        ("c0-cr", b"src/secrets/\renv.rs\0"),
        ("c0-us", b"src/secrets/\x1fenv.rs\0"),
        ("del", b"src/secrets/\x7fenv.rs\0"),
        ("backslash", b"src\\secrets\\env.rs\0"),
        ("absolute", b"/src/secrets/env.rs\0"),
        ("traversal", b"src/../secrets/env.rs\0"),
        ("dot-prefix", b"./src/secrets/env.rs\0"),
        ("dot-inner", b"src/./secrets/env.rs\0"),
        ("empty-component", b"src//secrets/env.rs\0"),
        ("trailing-slash", b"src/secrets/env.rs/\0"),
        ("empty-record", b"\0"),
        ("backtick", b"src/secrets/`env.rs\0"),
        ("paren", b"src/secrets/env(rs)\0"),
        ("star", b"src/secrets/*.rs\0"),
        ("hash", b"src/secrets/env#.rs\0"),
        ("dollar", b"src/secrets/$env.rs\0"),
        ("semicolon", b"src/secrets/env.rs;\0"),
        ("single-quote", b"src/secrets/'env.rs\0"),
        ("double-quote", b'src/secrets/"env.rs\0'),
        ("newline-delimited", b"src/secrets/env.rs\ndocs/admin_api.md\n"),
    )
    for label, data in unsafe_cases:
        parsed, classifiable = parse_nul_changed_files(data)
        if classifiable or parsed:
            failures.append(
                f"{label}: NUL parse must reject the stream without returning paths"
            )
            continue
        for event_name in ("pull_request", "merge_group"):
            mode, reason, gates, flag = plan_from_changed_bytes(event_name, data)
            if flag:
                failures.append(f"{label}/{event_name}: must not mark paths classifiable")
            if mode != "full" or reason != UNCLASSIFIABLE_REASON:
                failures.append(
                    f"{label}/{event_name}: must emit full mode with the unclassifiable reason"
                )
            if gates != all_true:
                failures.append(f"{label}/{event_name}: must schedule every job gate")
            if not reason.isascii() or any(ord(char) < 32 for char in reason):
                failures.append(f"{label}/{event_name}: reason must stay safe ASCII")

    with tempfile.TemporaryDirectory() as temp_dir:
        stream = Path(temp_dir) / "changed"
        stream.write_bytes(b"src/tls/pkcs11.rs\0")
        files, ok = read_changed_files(stream)
        if not ok or files != ["src/tls/pkcs11.rs"]:
            failures.append("read_changed_files must parse a NUL-terminated PKCS path")
        stream.write_bytes(b"src/secrets/env.rs")
        files, ok = read_changed_files(stream)
        if ok or files:
            failures.append("read_changed_files must reject a truncated NUL stream")

    return failures


INCLUDE_STR_REPO_PATH_RE = re.compile(r'include_str!\(\s*"((?:\.\./)+)([^"]+)"\s*\)')


def doc_parity_embedded_inputs(text: str) -> tuple[set[str], list[str]]:
    """Repository paths DOC_PARITY_TEST embeds with `include_str!`."""

    failures: list[str] = []
    embedded: set[str] = set()
    parts = PurePosixPath(DOC_PARITY_TEST).parent.parts
    for match in INCLUDE_STR_REPO_PATH_RE.finditer(text):
        ups = match.group(1).count("../")
        if ups > len(parts):
            failures.append(
                f"{DOC_PARITY_TEST}: include_str! path escapes the repository: "
                f"{match.group(0)!r}"
            )
            continue
        target = PurePosixPath(*parts[: len(parts) - ups], match.group(2))
        embedded.add(target.as_posix())
    if not embedded:
        failures.append(f"{DOC_PARITY_TEST}: found no include_str! inputs")
    return embedded, failures


def doc_parity_drift_errors(text: str, inputs: frozenset[str]) -> list[str]:
    """Compare the parity test's embedded paths with `inputs`, both ways."""

    embedded, failures = doc_parity_embedded_inputs(text)
    for missing in sorted(embedded - inputs):
        failures.append(
            f"{DOC_PARITY_TEST} embeds {missing}; add it to DOC_PARITY_TEST_INPUTS "
            "in .github/scripts/pr_ci_plan.py so a change to it runs the test"
        )
    for stale in sorted(inputs - embedded):
        failures.append(
            f"DOC_PARITY_TEST_INPUTS lists {stale}, which {DOC_PARITY_TEST} "
            "no longer embeds"
        )
    return failures


def doc_parity_scheduling_errors(inputs: frozenset[str]) -> list[str]:
    """Every listed doc-parity input must select full CI and `run_rust`."""

    failures: list[str] = []
    for path in sorted(inputs):
        if is_lightweight_path(path):
            failures.append(f"{path}: doc-parity input must select full CI")
        if not select_job_gates("pull_request", [path])["run_rust"]:
            failures.append(f"{path}: doc-parity input must schedule run_rust")
    return failures


def validate_doc_parity_inputs(repo_root: Path) -> list[str]:
    """Fail when DOC_PARITY_TEST_INPUTS drifts from the parity test's inputs.

    Each `include_str!` target of DOC_PARITY_TEST must be listed, so editing
    it alone still schedules the test, and each listed path must still be one
    of those targets, so the set never schedules the Rust lane for nothing.

    The comparison reads the checkout's test file, so it must run with the
    planner from the SAME revision. `self_test()` does not call it: on pull
    requests and merge groups CI Plan runs the trusted-base planner's
    self-test against the candidate checkout, and comparing the base set with
    a candidate test would refuse every change to the test's inputs, atomic or
    split. `.github/scripts/verify_required_ci.py` calls it next to the
    proposed planner's self-test, where both sides come from the candidate.
    """

    test_path = repo_root / DOC_PARITY_TEST
    try:
        text = test_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        return [f"{DOC_PARITY_TEST}: unreadable during doc-parity input scan: {error}"]
    return doc_parity_drift_errors(text, DOC_PARITY_TEST_INPUTS) + (
        doc_parity_scheduling_errors(DOC_PARITY_TEST_INPUTS)
    )


def doc_parity_self_test() -> list[str]:
    """Revision-independent checks: synthetic drift cases and this planner's
    own set. Safe to run from the trusted base against any checkout."""

    failures = doc_parity_scheduling_errors(DOC_PARITY_TEST_INPUTS)
    sample = (
        'const A: &str = include_str!("../../../CHANGELOG.md");\n'
        'const B: &str = include_str!( "../../../docs/upgrade_guide.md" );\n'
    )
    pair = frozenset({"CHANGELOG.md", "docs/upgrade_guide.md"})
    if doc_parity_drift_errors(sample, pair):
        failures.append("doc-parity drift check rejected a matching input set")
    missing = doc_parity_drift_errors(sample, frozenset({"CHANGELOG.md"}))
    if len(missing) != 1 or "embeds docs/upgrade_guide.md" not in missing[0]:
        failures.append(f"doc-parity drift check missed an unlisted input: {missing!r}")
    stale = doc_parity_drift_errors(sample, pair | {"docs/x.md"})
    if len(stale) != 1 or "lists docs/x.md" not in stale[0]:
        failures.append(f"doc-parity drift check missed a stale input: {stale!r}")
    if not doc_parity_drift_errors("fn main() {}", pair):
        failures.append("doc-parity drift check accepted a test with no inputs")
    escaped = doc_parity_drift_errors(
        'include_str!("../../../../etc/passwd")', frozenset()
    )
    if not any("escapes the repository" in failure for failure in escaped):
        failures.append("doc-parity drift check accepted a path above the repository")
    return failures


PERFORMANCE_TREE_REFERENCE_RE = re.compile(r"tests/performance/[A-Za-z0-9._/-]+")


def validate_performance_tree_inputs(repo_root: Path) -> list[str]:
    """Fail when root-crate code reads an unlisted tests/performance/ file.

    `run_rust` skips `tests/performance/` except for
    PERFORMANCE_TREE_WORKSPACE_INPUTS. A root-crate source or test that starts
    embedding another file from that tree would otherwise stop re-running when
    only that file changes, so any referenced path (outside comments) must be
    listed. References inside tests/performance/ itself are not root-crate code.
    """

    failures: list[str] = []
    for root_name in ("src", "tests"):
        root = repo_root / root_name
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*.rs")):
            rel = path.relative_to(repo_root).as_posix()
            if rel.startswith("tests/performance/"):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as error:
                failures.append(f"{rel}: unreadable during performance-input scan: {error}")
                continue
            for line in text.splitlines():
                code = line.split("//", 1)[0]
                for match in PERFORMANCE_TREE_REFERENCE_RE.finditer(code):
                    referenced = match.group(0).rstrip("/.")
                    if referenced not in PERFORMANCE_TREE_WORKSPACE_INPUTS:
                        failures.append(
                            f"{rel} references {referenced}; add it to "
                            "PERFORMANCE_TREE_WORKSPACE_INPUTS in "
                            ".github/scripts/pr_ci_plan.py so a change to it "
                            "schedules the Rust lane"
                        )
    return failures


def self_test() -> int:
    cases = [
        ("pull_request", ["docs/admin_api.md"], "light"),
        ("pull_request", ["README.md", "LICENSE-COMMERCIAL.md"], "light"),
        ("pull_request", [".agents/skills/opus-agents/scripts/dispatch-agent.sh"], "light"),
        ("pull_request", [".claude/rules/testing.md"], "light"),
        # Documentation no longer schedules live suites on a pull request.
        ("pull_request", ["docs/mesh.md"], "light"),
        ("pull_request", ["docs/cp_dp_mode.md"], "light"),
        ("pull_request", ["docs/configuration.md"], "light"),
        ("pull_request", ["docs/ci_cd.md"], "light"),
        ("pull_request", ["docs/plans/node_waypoint_transport_adr.md"], "light"),
        # Executable contract inputs and governance inputs stay full.
        ("pull_request", ["docs/prometheus_metric_contract.json"], "full"),
        ("pull_request", ["docs/prometheus_metrics.md"], "full"),
        # Release-note documents embedded by the changelog parity unit test.
        ("pull_request", ["CHANGELOG.md"], "full"),
        ("pull_request", ["docs/upgrade_guide.md"], "full"),
        ("pull_request", ["docs/migrations.md"], "full"),
        ("pull_request", ["CHANGELOG.md", "docs/upgrade_guide.md"], "full"),
        ("merge_group", ["CHANGELOG.md"], "full"),
        (
            "pull_request",
            ["vendor/tungstenite-0.29.0-ferrum-patched/README.md"],
            "full",
        ),
        (
            "pull_request",
            ["charts/ferrum-mesh/templates/node-agent.md"],
            "full",
        ),
        ("pull_request", ["docs/vendored-patch-lifecycle.json"], "full"),
        ("pull_request", ["docs/dependency-policy.md"], "full"),
        (
            "pull_request",
            [
                "docs/upstream-h3-patches/"
                "002-extended-connect-websocket-protocol/README.md"
            ],
            "full",
        ),
        ("pull_request", ["src/proxy/legacy.rs", "notes.md"], "full"),
        ("pull_request", ["src/proxy/mod.rs"], "full"),
        ("pull_request", ["docs/admin_api.md", "Cargo.lock"], "full"),
        ("pull_request", [".github/workflows/ci.yml"], "full"),
        ("pull_request", [".github/workflows/perf-benchmark.yml"], "full"),
        ("pull_request", ["scripts/check_advisory_expiry.sh"], "full"),
        ("pull_request", ["tests/README.md", "tests/unit_tests.rs"], "full"),
        ("pull_request", [], "full"),
        ("merge_group", ["docs/admin_api.md"], "light"),
        ("merge_group", ["src/proxy/mod.rs"], "full"),
        ("merge_group", [], "full"),
        ("merge_group", ["docs/admin_api.md", "src/proxy/mod.rs"], "full"),
        ("push", ["docs/ci_cd.md"], "full"),
        ("workflow_dispatch", [], "full"),
        ("pull_request", ["src/../secrets/env.rs"], "full"),
        ("pull_request", ["docs/admin_api.md", "docs/`evil`.md"], "full"),
        ("merge_group", ["src/secrets/\tenv.rs"], "full"),
    ]
    failures: list[str] = []
    for event_name, changed, expected in cases:
        mode, _ = select_mode(event_name, changed)
        if mode != expected:
            failures.append(
                f"{event_name} {changed!r}: expected {expected}, selected {mode}"
            )

    for changed in (
        ["src/../secrets/env.rs"],
        ["docs/admin_api.md", "docs/`evil`.md"],
        ["src/secrets/\tenv.rs"],
    ):
        mode, reason = select_mode("pull_request", changed)
        if mode != "full" or reason != UNCLASSIFIABLE_REASON:
            failures.append(
                "unclassifiable string paths must emit full mode with the canned reason"
            )
        if any(path in reason for path in changed):
            failures.append("unclassifiable reason must not echo changed paths")

    # Every gated job is off unless a path it owns changed.
    all_false = {name: False for name in JOB_GATE_NAMES}
    unit_only = all_false | {"run_rust": True}
    unit_and_lint = unit_only | {"run_lint": True}
    # Ordinary source files outside the Redis replay-authority surface run
    # unit, lint, integration, functional, and artifacts without spinning up
    # the dedicated two-replica Redis regression runner.
    src_no_redis = all_false | {
        "run_rust": True,
        "run_lint": True,
        "run_integration": True,
        "run_functional": True,
        "run_artifacts": True,
    }
    src_with_redis = src_no_redis | {"run_plugin_hardening_redis": True}
    gate_cases = [
        # Release-note documents run only the unit parity tests (skipping
        # lint, artifact builds, integration, functional, and Redis regression).
        ("pull_request", ["CHANGELOG.md"], unit_only),
        ("pull_request", ["docs/upgrade_guide.md"], unit_only),
        ("pull_request", ["docs/migrations.md"], unit_only),
        # Nothing Rust-related: only planning/policy run.
        (
            "pull_request",
            [".github/workflows/perf-benchmark.yml"],
            all_false,
        ),
        (
            "pull_request",
            ["docs/admin_api.md", "README.md"],
            all_false,
        ),
        (
            "pull_request",
            ["tests/k8s/multicluster-federation/run.sh"],
            all_false,
        ),
        (
            "pull_request",
            ["comparison/README.md", "examples/foo.yaml"],
            all_false,
        ),
        # Helm and the shared contract inputs.
        (
            "pull_request",
            ["charts/ferrum-gateway/values.yaml"],
            {
                "run_helm": True,
                "run_artifacts": True,
                "run_rust": True,
                "run_lint": False,
                "run_integration": False,
                "run_functional": False,
                "run_plugin_hardening_redis": False,
                "run_platform_build": False,
            },
        ),
        (
            "pull_request",
            ["Dockerfile"],
            {
                "run_helm": True,
                "run_rust": True,
                "run_integration": True,
                "run_artifacts": True,
                "run_ebpf_kernel_live": False,
                "run_netns_capture_live": False,
                "run_two_cluster_live": False,
            },
        ),
        (
            "pull_request",
            ["docs/prometheus_metric_contract.json"],
            {
                "run_helm": True,
                "run_rust": True,
                "run_artifacts": True,
                "run_lint": False,
                "run_integration": False,
                "run_functional": False,
            },
        ),
        (
            "pull_request",
            ["docs/prometheus_metrics.md"],
            {
                "run_helm": True,
                "run_rust": True,
                "run_artifacts": True,
                "run_lint": False,
                "run_integration": False,
                "run_functional": False,
            },
        ),
        (
            "pull_request",
            [".github/scripts/validate_prometheus_metric_contract.py"],
            {"run_helm": True, "run_rust": False},
        ),
        (
            "pull_request",
            [".github/scripts/extract_rendered_prometheus_rules.py"],
            {"run_helm": True},
        ),
        # Ordinary source and test changes: only owning lanes run.
        ("pull_request", ["src/backend_conn_limit.rs"], src_no_redis),
        ("pull_request", ["src/proxy/tcp_proxy.rs"], src_with_redis),
        ("pull_request", ["src/router_cache.rs"], src_with_redis),
        ("pull_request", ["src/plugins/cors.rs"], src_no_redis),
        ("pull_request", ["src/plugins/request_deduplication.rs"], src_with_redis),
        ("pull_request", ["src/plugins/hmac_auth.rs"], src_with_redis),
        ("pull_request", ["src/plugins/utils/dpop.rs"], src_with_redis | {"run_service_integration": True, "run_standalone_cargo": True}),
        ("pull_request", ["src/plugins/jwks_auth.rs"], src_with_redis),
        ("pull_request", ["src/plugins/rate_limiting.rs"], src_with_redis),
        ("pull_request", ["src/plugins/ai_semantic_cache.rs"], src_with_redis | {"run_standalone_cargo": True}),
        ("pull_request", ["src/plugins/ai_transcript_audit.rs"], src_with_redis),
        ("pull_request", ["src/plugins/response_mock.rs"], src_with_redis),
        ("pull_request", ["src/plugins/a2a_gateway.rs"], src_with_redis),
        ("pull_request", ["src/dns/mod.rs"], src_with_redis),
        ("pull_request", ["src/policy_path.rs"], src_with_redis),
        ("pull_request", [".clippy.toml"], all_false | {"run_lint": True}),
        ("pull_request", ["src/admin/handlers.rs"], src_no_redis),
        ("pull_request", ["tests/unit/plugins/cors_tests.rs"], unit_and_lint),
        (
            "pull_request",
            ["tests/unit/plugins/jwks_auth_support.rs"],
            unit_and_lint | {"run_integration": True, "run_artifacts": True},
        ),
        (
            "pull_request",
            ["tests/support/diagnostic_interest.rs"],
            src_with_redis,
        ),
        ("pull_request", ["tests/config.yaml"], unit_and_lint),
        ("pull_request", ["examples/hbone_perf_fixture.rs"], unit_and_lint),
        (
            "pull_request",
            ["tests/integration/admin_audit_rbac_tests.rs"],
            unit_and_lint | {"run_integration": True, "run_artifacts": True},
        ),
        (
            "pull_request",
            ["tests/functional/functional_admin_test.rs"],
            unit_and_lint | {"run_functional": True, "run_artifacts": True},
        ),
        (
            "pull_request",
            ["tests/functional/functional_redis_rate_limiting_test.rs"],
            unit_and_lint
            | {
                "run_functional": True,
                "run_plugin_hardening_redis": True,
                "run_artifacts": True,
            },
        ),
        (
            "pull_request",
            ["tests/functional/functional_ai_plugins_test.rs"],
            unit_and_lint
            | {
                "run_functional": True,
                "run_plugin_hardening_redis": True,
                "run_artifacts": True,
            },
        ),
        (
            "pull_request",
            ["ferrum.conf"],
            unit_only
            | {
                "run_integration": True,
                "run_functional": True,
                "run_plugin_hardening_redis": True,
                "run_artifacts": True,
            },
        ),
        (
            "pull_request",
            ["openapi.yaml"],
            unit_only | {"run_integration": True, "run_artifacts": True},
        ),
        (
            "pull_request",
            ["src/modes/grpc_tls_reload.rs"],
            src_with_redis,
        ),
        # Build-graph inputs fan out to every compile-based job, but the
        # privileged live suites stay on main.
        (
            "pull_request",
            ["Cargo.lock"],
            {
                "run_rust": True,
                "run_lint": True,
                "run_integration": True,
                "run_functional": True,
                "run_plugin_hardening_redis": True,
                "run_artifacts": True,
                "run_acme": True,
                "run_conformance": True,
                "run_service_integration": True,
                "run_ebpf_userspace": True,
                "run_fuzz_smoke": True,
                "run_platform_build": True,
                "run_vendor_patches": True,
                "run_dependency_audit": True,
                "run_standalone_cargo": True,
                "run_secrets_backends": True,
                "run_pkcs11": True,
                "run_ebpf_kernel_live": False,
                "run_netns_capture_live": False,
                "run_two_cluster_live": False,
                "run_ebpf_build": False,
            },
        ),
        (
            "pull_request",
            ["rust-toolchain.toml"],
            {
                "run_rust": True,
                "run_lint": True,
                "run_integration": True,
                "run_functional": True,
                "run_plugin_hardening_redis": True,
                "run_acme": True,
                "run_conformance": True,
                "run_ebpf_kernel_live": False,
                "run_netns_capture_live": False,
                "run_two_cluster_live": False,
            },
        ),
        (
            "pull_request",
            [".github/workflows/ci.yml"],
            {
                "run_rust": True,
                "run_lint": True,
                "run_integration": True,
                "run_functional": True,
                "run_plugin_hardening_redis": True,
                "run_artifacts": True,
                "run_helm": True,
                "run_ebpf_kernel_live": True,
                "run_netns_capture_live": True,
                "run_two_cluster_live": True,
                "run_secrets_backends": True,
                "run_pkcs11": True,
                "run_acme": True,
                "run_conformance": True,
                "run_service_integration": True,
                "run_ebpf_userspace": True,
                "run_fuzz_smoke": True,
                "run_platform_build": True,
                "run_vendor_patches": True,
                "run_dependency_audit": True,
                "run_standalone_cargo": True,
                "run_ebpf_build": False,
            },
        ),
        # Feature-gated compile jobs.
        (
            "pull_request",
            ["src/tls/acme.rs"],
            src_with_redis | {"run_acme": True, "run_pkcs11": False},
        ),
        (
            "pull_request",
            ["src/tls/mod.rs"],
            src_with_redis
            | {
                "run_acme": True,
                "run_pkcs11": True,
                "run_fuzz_smoke": True,
                "run_standalone_cargo": True,
            },
        ),
        (
            "pull_request",
            ["tests/acme_dns01/mod.rs"],
            unit_and_lint | {"run_acme": True},
        ),
        (
            "pull_request",
            ["src/secrets/vault.rs"],
            src_no_redis | {"run_secrets_backends": True, "run_platform_build": True},
        ),
        (
            "pull_request",
            ["src/tls/pkcs11.rs"],
            src_with_redis | {"run_pkcs11": True, "run_acme": True},
        ),
        (
            "pull_request",
            ["tests/conformance/istio_virtual_service.rs"],
            unit_and_lint | {"run_conformance": True},
        ),
        (
            "pull_request",
            ["src/modes/mesh/policy.rs"],
            src_with_redis
            | {
                "run_helm": True,
                "run_conformance": True,
                "run_netns_capture_live": True,
                "run_two_cluster_live": True,
                "run_standalone_cargo": True,
            },
        ),
        (
            "pull_request",
            ["src/xds/mod.rs"],
            src_no_redis | {"run_conformance": True, "run_standalone_cargo": True},
        ),
        (
            "pull_request",
            ["tests/service_integration/ldap.rs"],
            unit_and_lint | {"run_service_integration": True},
        ),
        (
            "pull_request",
            ["schemas/clickhouse/charges.sql"],
            all_false
            | {
                "run_integration": True,
                "run_artifacts": True,
                "run_service_integration": True,
            },
        ),
        # Shared host-port allocator: compiled into the secrets fixtures too, so
        # it schedules both container suites (issue #5488).
        (
            "pull_request",
            ["tests/service_integration/common/host_ports.rs"],
            unit_and_lint
            | {
                "run_service_integration": True,
                "run_secrets_backends": True,
            },
        ),
        # Shared container-start retry: compiled into the secrets fixtures too
        # (follow-up to #5881), so it schedules both container suites.
        (
            "pull_request",
            ["tests/service_integration/common/container_retry.rs"],
            unit_and_lint
            | {
                "run_service_integration": True,
                "run_secrets_backends": True,
            },
        ),
        # The startup smoke spawns through the shared port registry and gateway
        # harness, both compiled into the secrets target (issues #7076, #7077).
        (
            "pull_request",
            ["tests/common/gateway_harness.rs"],
            src_with_redis | {"run_secrets_backends": True},
        ),
        (
            "merge_group",
            ["tests/scaffolding/ports.rs"],
            src_with_redis | {"run_secrets_backends": True},
        ),
        (
            "pull_request",
            ["src/plugins/ldap_auth.rs"],
            src_no_redis | {"run_service_integration": True},
        ),
        (
            "pull_request",
            ["src/service_discovery/consul.rs"],
            src_no_redis | {"run_service_integration": True},
        ),
        (
            "pull_request",
            ["src/ebpf/loader.rs"],
            src_no_redis
            | {"run_ebpf_userspace": True, "run_ebpf_kernel_live": True},
        ),
        (
            "pull_request",
            ["ebpf/ferrum-ebpf/src/main.rs"],
            {
                "run_rust": True,
                "run_lint": True,
                "run_integration": True,
                "run_functional": True,
                "run_plugin_hardening_redis": True,
                "run_ebpf_build": True,
                "run_ebpf_userspace": True,
                "run_ebpf_kernel_live": True,
                "run_dependency_audit": True,
                "run_netns_capture_live": False,
                "run_two_cluster_live": False,
            },
        ),
        (
            "pull_request",
            ["fuzz/fuzz_targets/traceparent.rs"],
            {"run_fuzz_smoke": True, "run_standalone_cargo": True, "run_rust": False, "run_lint": False},
        ),
        (
            "pull_request",
            ["src/fuzz_support.rs"],
            src_no_redis | {"run_fuzz_smoke": True, "run_standalone_cargo": True},
        ),
        (
            "pull_request",
            ["src/proxy/proxy_protocol.rs"],
            src_with_redis | {"run_fuzz_smoke": True, "run_standalone_cargo": True},
        ),
        (
            "pull_request",
            ["src/tls/ocsp.rs"],
            {"run_fuzz_smoke": True, "run_standalone_cargo": True},
        ),
        (
            "pull_request",
            ["src/identity/jwt_svid/strict_json.rs"],
            {"run_fuzz_smoke": True, "run_standalone_cargo": True},
        ),
        (
            "pull_request",
            ["vendor/h3-0.0.9-ferrum-patched/src/lib.rs"],
            {
                "run_rust": True,
                "run_lint": True,
                "run_integration": True,
                "run_functional": True,
                "run_plugin_hardening_redis": True,
                "run_vendor_patches": True,
                "run_dependency_audit": True,
                "run_fuzz_smoke": True,
                "run_helm": False,
                "run_netns_capture_live": False,
            },
        ),
        (
            "pull_request",
            ["deny.toml"],
            all_false | {"run_dependency_audit": True, "run_rust": True},
        ),
        # Issue #7284: the modules `build.rs` `include!`s and the lint
        # configuration must not leave every gate false (a no-CI merge).
        (
            "pull_request",
            ["build/protoc_preflight.rs"],
            {
                "run_rust": True,
                "run_lint": True,
                "run_integration": True,
                "run_functional": True,
                "run_plugin_hardening_redis": True,
                "run_artifacts": True,
                "run_acme": True,
                "run_conformance": True,
                "run_service_integration": True,
                "run_ebpf_userspace": True,
                "run_platform_build": True,
                "run_secrets_backends": True,
                "run_pkcs11": True,
                "run_standalone_cargo": True,
                "run_ebpf_kernel_live": False,
                "run_two_cluster_live": False,
            },
        ),
        (
            "merge_group",
            ["build/plugin_migration_exports.rs"],
            {"run_rust": True, "run_lint": True, "run_platform_build": True},
        ),
        (
            "pull_request",
            ["clippy.toml"],
            all_false | {"run_lint": True},
        ),
        # `setup-fast-linker` and the `lint` job run this script before a build.
        (
            "pull_request",
            [".github/scripts/prewrite_snapshot_swap.sh"],
            {
                "run_rust": True,
                "run_lint": True,
                "run_integration": True,
                "run_functional": True,
                "run_secrets_backends": True,
                "run_pkcs11": True,
                "run_vendor_patches": True,
                "run_standalone_cargo": True,
                "run_ebpf_kernel_live": True,
                "run_netns_capture_live": True,
                "run_two_cluster_live": True,
            },
        ),
        # A root file merely named like the build tree stays out of the lane.
        (
            "pull_request",
            ["build.rs.md"],
            all_false,
        ),
        (
            "pull_request",
            ["docs/vendored-patch-lifecycle.json", "docs/dependency-policy.md"],
            {"run_dependency_audit": True, "run_rust": False, "run_lint": False},
        ),
        (
            "pull_request",
            [
                "docs/upstream-hyper-patches/002-min-data-frame-capacity/"
                "hyper-min-data-frame-capacity.patch"
            ],
            {
                "run_dependency_audit": True,
                "run_vendor_patches": False,
                "run_artifacts": False,
                "run_rust": False,
                "run_lint": False,
            },
        ),
        (
            "pull_request",
            [".github/scripts/verify_hyper_patch_stack.py"],
            {
                "run_dependency_audit": True,
                "run_vendor_patches": False,
                "run_artifacts": False,
                "run_rust": False,
                "run_lint": False,
            },
        ),
        (
            "pull_request",
            ["scripts/check_advisory_expiry.sh"],
            {"run_dependency_audit": True, "run_rust": False, "run_lint": False},
        ),
        (
            "pull_request",
            ["scripts/verify_dependency_security_chain.py"],
            {"run_dependency_audit": True, "run_rust": False, "run_lint": False},
        ),
        # Standalone benchmark workspaces are not root-crate inputs; their own
        # workflows (benchmark-harness-tests, performance-regression) own their
        # runs, and the standalone-cargo gate owns their fmt/check. Standalone
        # lockfiles are also dependency-audit inputs.
        (
            "pull_request",
            ["tests/performance/mesh/benches/rr_selection.rs"],
            all_false | {"run_standalone_cargo": True},
        ),
        (
            "pull_request",
            [
                "tests/performance/multi_protocol/proto_bench.rs",
                "tests/performance/multi_protocol/Cargo.lock",
            ],
            all_false | {"run_standalone_cargo": True, "run_dependency_audit": True},
        ),
        (
            "pull_request",
            ["tests/performance/payload_size/Cargo.lock"],
            all_false | {"run_standalone_cargo": True, "run_dependency_audit": True},
        ),
        (
            "pull_request",
            ["tests/performance/multi_protocol/run_protocol_test.sh"],
            all_false,
        ),
        (
            "pull_request",
            [".github/scripts/standalone_cargo_manifests.py"],
            all_false | {"run_standalone_cargo": True, "run_dependency_audit": True},
        ),
        # ...except the fixtures root-crate unit tests embed.
        (
            "pull_request",
            ["tests/performance/mesh-hbone-e2e/run.sh"],
            unit_only,
        ),
        (
            "pull_request",
            ["tests/performance/mesh-hbone-e2e/README.sh"],
            all_false,
        ),
        # Live suites: only their owner paths schedule them on a PR.
        (
            "pull_request",
            ["src/proxy/netns_capture.rs"],
            src_with_redis
            | {
                "run_ebpf_kernel_live": False,
                "run_netns_capture_live": True,
                "run_two_cluster_live": False,
            },
        ),
        (
            "pull_request",
            ["src/proxy/host_udp_capture.rs"],
            {
                "run_ebpf_kernel_live": False,
                "run_netns_capture_live": True,
                "run_two_cluster_live": False,
            },
        ),
        (
            "pull_request",
            ["src/proxy/hbone_proxy.rs"],
            src_with_redis | {"run_two_cluster_live": True, "run_netns_capture_live": False},
        ),
        (
            "pull_request",
            ["src/capture/mod.rs"],
            src_no_redis
            | {
                "run_ebpf_kernel_live": True,
                "run_netns_capture_live": True,
                "run_ebpf_userspace": True,
                "run_conformance": True,
                "run_two_cluster_live": False,
            },
        ),
        (
            "pull_request",
            ["src/socket_opts.rs"],
            src_no_redis,
        ),
        (
            "pull_request",
            ["src/tls/backend.rs"],
            src_with_redis | {"run_acme": True, "run_pkcs11": True},
        ),
        (
            "pull_request",
            ["tests/functional/fixtures/two_cluster_spire.sh"],
            {"run_two_cluster_live": True, "run_rust": True, "run_functional": True},
        ),
        (
            "pull_request",
            ["tests/windows_confinement_tests.rs"],
            unit_and_lint,
        ),
        # Gate controllers force every suite on.
        (
            "pull_request",
            [".github/scripts/pr_ci_plan.py"],
            {name: True for name in JOB_GATE_NAMES},
        ),
        (
            "pull_request",
            [".github/scripts/live_suite_path_filter.py"],
            {name: True for name in JOB_GATE_NAMES},
        ),
        # Non-PR events and empty diffs schedule everything.
        ("push", ["docs/ci_cd.md"], {name: True for name in JOB_GATE_NAMES}),
        ("pull_request", [], {name: True for name in JOB_GATE_NAMES}),
        ("merge_group", ["README.md"], {name: False for name in JOB_GATE_NAMES}),
        ("workflow_dispatch", [], {name: True for name in JOB_GATE_NAMES}),
    ]
    for event_name, changed, expected in gate_cases:
        selected = select_job_gates(event_name, changed)
        for gate, expected_value in expected.items():
            if selected[gate] != expected_value:
                failures.append(
                    f"{event_name} {changed!r}: expected {gate}={expected_value}, "
                    f"selected {selected[gate]}"
                )

    # Legacy-caller contract: older un-rebased workflows that invoke the
    # planner without `FERRUM_CI_PLAN_GRANULAR_GATES=1` rely on `run_rust`
    # covering lint, integration, functional, and Redis regression.
    for path in (
        "clippy.toml",
        "schemas/clickhouse/charges.sql",
        "tests/unit/plugins/cors_tests.rs",
        "CHANGELOG.md",
    ):
        legacy = select_job_gates("pull_request", [path], granular_gates=False)
        if not (legacy["run_rust"] and legacy["run_artifacts"]):
            failures.append(
                f"legacy-caller contract failed for {path}: expected run_rust=True "
                f"and run_artifacts=True, got {legacy!r}"
            )

    with tempfile.TemporaryDirectory() as temp_dir:
        changed_file = Path(temp_dir) / "changed.z"
        changed_file.write_bytes(b"clippy.toml\0")
        planner_path = Path(__file__).resolve()
        cli_cmd = [
            sys.executable,
            "-I",
            "-c",
            (
                'import runpy, sys; sys.path.insert(0, sys.argv.pop(1)); '
                'sys.argv[0] = sys.argv.pop(1); runpy.run_path(sys.argv[0], run_name="__main__")'
            ),
            str(planner_path.parent),
            str(planner_path),
            "--event-name",
            "pull_request",
            "--changed-files",
            str(changed_file),
        ]
        base_env = {k: v for k, v in os.environ.items() if k != "FERRUM_CI_PLAN_GRANULAR_GATES"}
        legacy_cli = subprocess.run(
            cli_cmd,
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if legacy_cli.returncode != 0 or "run_rust=true" not in legacy_cli.stdout.splitlines():
            failures.append(
                f"CLI without FERRUM_CI_PLAN_GRANULAR_GATES must emit legacy run_rust=true: "
                f"rc={legacy_cli.returncode}, stdout={legacy_cli.stdout!r}, stderr={legacy_cli.stderr!r}"
            )
        granular_cli = subprocess.run(
            cli_cmd,
            env=base_env | {"FERRUM_CI_PLAN_GRANULAR_GATES": "1"},
            capture_output=True,
            text=True,
            check=False,
        )
        granular_lines = set(granular_cli.stdout.splitlines())
        if granular_cli.returncode != 0 or not (
            "run_lint=true" in granular_lines
            and "run_rust=false" in granular_lines
            and "run_artifacts=false" in granular_lines
        ):
            failures.append(
                f"CLI with FERRUM_CI_PLAN_GRANULAR_GATES=1 must emit granular clippy-only gates: "
                f"rc={granular_cli.returncode}, stdout={granular_cli.stdout!r}, stderr={granular_cli.stderr!r}"
            )

    if live_suite_self_test() != 0:
        failures.append("live-suite path-filter self-test failed")
    failures.extend(action_pinning_self_test())
    failures.extend(validate_action_pinning_policy(Path.cwd()))
    failures.extend(validate_performance_tree_inputs(Path.cwd()))
    failures.extend(doc_parity_self_test())
    failures.extend(nul_transport_self_test())
    for failure in failures:
        print(f"::error::{failure}", file=sys.stderr)
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--event-name")
    parser.add_argument("--changed-files", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return self_test()
    if not args.event_name:
        parser.error("--event-name is required unless --self-test is used")

    data = b""
    if args.changed_files is not None:
        data = args.changed_files.read_bytes()
    granular_gates = os.environ.get("FERRUM_CI_PLAN_GRANULAR_GATES") == "1"
    mode, reason, gates, paths_classifiable = plan_from_changed_bytes(
        args.event_name, data, granular_gates=granular_gates
    )
    print(f"mode={mode}")
    # Workflow ci-plan treats this flag as a trust/transport version handshake:
    # unless it is exactly "true", every job gate is forced on.
    print(f"paths_classifiable={str(paths_classifiable).lower()}")
    print(f"reason={reason}")
    for name, enabled in gates.items():
        print(f"{name}={str(enabled).lower()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
