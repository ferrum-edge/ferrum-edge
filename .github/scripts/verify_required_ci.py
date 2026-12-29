#!/usr/bin/env python3
"""Verify that the CI aggregate waits on every required validation job."""

from __future__ import annotations

import ast
import json
import os
import re
import shlex
import sys
import textwrap
import tomllib
from pathlib import Path, PurePosixPath

from test_ci_policy_parallel import run_self_test as ci_policy_parallel_self_test
from test_release_dispatch import run_self_test as release_dispatch_self_test
from test_latest_trusted_scheduled_runs import (
    run_self_test as latest_trusted_scheduled_runs_self_test,
)
from test_smoke_sqlite_volume import (
    run_self_test as smoke_sqlite_volume_self_test,
)
from test_unit_ci import (
    check_repository as unit_ci_contract_errors,
    self_test as unit_ci_self_test,
)

from check_markdown_links import check_repository, run_self_test
from ci_gate_replay import self_test as ci_gate_replay_self_test
from check_node_agent_chart_runtime import (
    check_repository as check_node_agent_chart_runtime,
    main as node_agent_chart_runtime_main,
)
from ci_runtime_plan import (
    SUITE_PATTERNS as CI_RUNTIME_SUITE_PATTERNS,
)
from live_suite_path_filter import (
    LIVE_SUITE_DOCUMENTATION_PATHS,
    SUITE_PATTERNS,
    exact_path_patterns,
)
from pr_ci_plan import (
    FULL_CI_DOCUMENTATION_PATHS,
    JOB_GATE_NAMES,
    UNCLASSIFIABLE_REASON,
    self_test as planner_self_test,
    validate_doc_parity_inputs,
)
from validate_live_assertions import (
    run_self_test as live_assertion_validator_self_test,
)
from validate_migrate_k8s_contract import (
    run_self_test as published_image_tags_self_test,
)
from verify_coverage_workflow import (
    main as coverage_workflow_main,
)
from verify_mesh_performance_baselines_workflow import (
    main as mesh_baselines_workflow_main,
)
from verify_protocol_perf_regression_workflow import (
    self_test as protocol_perf_workflow_self_test,
    validate_repository_contract as protocol_perf_repository_contract,
)
from verify_main_latest_image_workflow import (
    main as main_latest_image_workflow_main,
)
from verify_install_docs_contract import (
    run_self_test as install_docs_contract_self_test,
)
from verify_install_docs_contract import (
    check_repository as check_install_docs_contract,
)
from verify_linux_gnu_abi import (
    run_self_test as linux_gnu_abi_self_test,
)
from verify_linux_gnu_abi import (
    check_repository as check_linux_gnu_abi_contract,
)
from verify_publication_gate import (
    ContractError as PublicationContractError,
    load_inventory as load_publication_inventory,
    repository_contract_errors as publication_gate_contract_errors,
    required_context_parity_errors as publication_context_parity_errors,
    self_test as publication_gate_self_test,
)
from verify_release_image_attestations import (
    run_self_test as release_attestation_self_test,
)
from verify_release_image_attestations import (
    validate_release_workflow,
)
from verify_workflow_permissions import (
    check_repository as workflow_permission_errors,
    run_self_test as workflow_permissions_self_test,
)
from verify_ci_runtime_cache import (
    CANONICAL_MERGE_GROUP_BODY,
    CANONICAL_PULL_REQUEST_BODY,
    CANONICAL_PUSH_MAIN_BODY,
    _extract_step_keys_and_scalars,
    _has_explicit_yaml_key,
    _section_has_mapping_key,
    _try_yaml_safe_load,
    _yaml_tree_has_key,
    check_fips_aggregate_guards,
    extract_job,
    extract_job_steps,
    job_if,
    job_steps,
    main as ci_runtime_cache_main,
    parse_canonical_on_events,
    step_if,
    step_run_ends_with_exit,
)


REQUIRED_JOBS = {
    "ci-plan",
    "ci-policy",
    "test-unit",
    "test-acme",
    "test-secrets",
    "test-service-integration",
    "test-pkcs11-softhsm",
    "build-test-artifacts",
    "test-integration",
    "test-conformance",
    "dependency-audit",
    "test-vendor-patches",
    "test-functional",
    "plugin-hardening-redis-regression",
    "helm-chart",
    "lint",
    "fuzz-smoke",
    "build-ebpf",
    "build-ebpf-userspace",
    "ebpf-live",
    "netns-capture-live",
    "two-cluster-mesh-live",
    "build-binaries",
    "standalone-cargo",
}

# Every compile-based job is path-gated by the PR planner (PATH_GATED_JOBS): a
# job runs on a pull request only when the planner proves a path it owns
# changed, and on every push to `main` (the planner force-schedules every gate
# there).

# Job -> planner output that schedules it. Several jobs share the broad
# `run_rust` compile-and-test gate; the rest carry a narrow owner-path gate.
PATH_GATED_JOBS = {
    "helm-chart": "run_helm",
    "build-ebpf": "run_ebpf_build",
    "ebpf-live": "run_ebpf_kernel_live",
    "netns-capture-live": "run_netns_capture_live",
    "two-cluster-mesh-live": "run_two_cluster_live",
    "test-secrets": "run_secrets_backends",
    "test-pkcs11-softhsm": "run_pkcs11",
    "test-unit": "run_rust",
    "build-test-artifacts": "run_artifacts",
    "test-integration": "run_integration",
    "test-functional": "run_functional",
    "plugin-hardening-redis-regression": "run_plugin_hardening_redis",
    "lint": "run_lint",
    "test-acme": "run_acme",
    "test-conformance": "run_conformance",
    "test-service-integration": "run_service_integration",
    "build-ebpf-userspace": "run_ebpf_userspace",
    "fuzz-smoke": "run_fuzz_smoke",
    "build-binaries": "run_platform_build",
    "test-vendor-patches": "run_vendor_patches",
    "dependency-audit": "run_dependency_audit",
    "standalone-cargo": "run_standalone_cargo",
}

# Every path-gated job keeps this exact event set: PRs, merge-queue checks,
# pushes to main, and manual workflow_dispatch. Omitting dispatch would skip
# Secret Backends / PKCS#11 (and the rest) on a manual full-mode run even
# though the planner force-schedules those gates.
PATH_GATED_EVENT_GUARD = (
    "(github.event_name == 'pull_request' || "
    "github.event_name == 'merge_group' || "
    "(github.event_name == 'push' && github.ref == 'refs/heads/main') || "
    "github.event_name == 'workflow_dispatch')"
)

REMOVED_JOBS = {
    "fmt",
    "test-lib",
    "build-integration-tests-archive",
    "test-integration-coverage",
    "build-gateway-binary",
    "build-functional-tests-archive",
    "detect-ebpf-live-changes",
    "mesh-multicluster-federation",
    "mesh-e2e-sidecar",
}

REMOVED_MIRROR_JOBS = {
    "coverage-gate",
    "gateway-api-conformance",
    "mesh-e2e-sidecar-live",
}

DEDICATED_REQUIRED_CHECKS = {
    ".github/workflows/coverage.yml": {
        "job": "coverage-merge",
        "name": "Merge Coverage",
        "needs": {"coverage-plan", "coverage-shard"},
        "contract": {
            "needs.coverage-plan.result != 'success'",
            "needs.coverage-plan.outputs.mode == 'skip'",
            "needs.coverage-plan.outputs.mode != 'skip' && needs.coverage-shard.result != 'success'",
            "!contains(fromJSON('[\"skip\", \"plugin\", \"shards\", \"full\"]'), needs.coverage-plan.outputs.mode)",
        },
    },
    ".github/workflows/gateway-api-conformance.yml": {
        "job": "gate",
        "name": "Gateway API Conformance",
        "needs": {"changes", "gateway-api-conformance"},
        "contract": {
            '${{ needs.changes.result }}" != "success"',
            '${{ needs.changes.outputs.relevant }}" = "false"',
            '${{ needs.changes.outputs.relevant }}" != "true"',
            '${{ needs.gateway-api-conformance.result }}" != "success"',
        },
    },
    ".github/workflows/mesh-e2e-sidecar-live.yml": {
        "job": "gate",
        "name": "Mesh E2E Sidecar Live",
        "needs": {"changes", "mesh-e2e-sidecar-live"},
        "contract": {
            '${{ needs.changes.result }}" != "success"',
            '${{ needs.changes.outputs.relevant }}" = "false"',
            '${{ needs.changes.outputs.relevant }}" != "true"',
            '${{ needs.mesh-e2e-sidecar-live.result }}" != "success"',
        },
    },
    ".github/workflows/mesh-e2e-service-waypoint-live.yml": {
        "job": "gate",
        "name": "Mesh E2E ServiceWaypoint Live",
        "needs": {"changes", "mesh-e2e-service-waypoint-live"},
        "contract": {
            "CHANGES_RESULT: ${{ needs.changes.result }}",
            "RELEVANT: ${{ needs.changes.outputs.relevant }}",
            "LIVE_RESULT: ${{ needs.mesh-e2e-service-waypoint-live.result }}",
            "L7_STATE: ${{ needs.mesh-e2e-service-waypoint-live.outputs.l7_state }}",
            'if [ "$CHANGES_RESULT" != "success" ]; then',
            'if [ "$RELEVANT" = "false" ]; then',
            'if [ "$RELEVANT" != "true" ]; then',
            'if [ "$LIVE_RESULT" != "success" ]; then',
            'case "$L7_STATE" in',
            "present)",
        },
    },
    ".github/workflows/multicluster-federation-live.yml": {
        "job": "gate",
        "name": "Multicluster Federation Live",
        # The aggregate is also the emitted-artifact release gate: it downloads
        # the published `multicluster-federation-results` artifact and validates
        # live-assertions.json against the GA/release contract. The artifact
        # steps are pinned below so a later pull request cannot keep the check
        # name while dropping the validation, and `validate=true` is emitted
        # only after the relevant-and-successful path is positively established.
        "needs": {
            "changes",
            "multicluster-federation-live",
        },
        "contract": {
            '${{ needs.changes.result }}" != "success"',
            '${{ needs.changes.outputs.relevant }}" = "false"',
            '${{ needs.changes.outputs.relevant }}" != "true"',
            '${{ needs.multicluster-federation-live.result }}" != "success"',
            'echo "validate=false" >> "$GITHUB_OUTPUT"',
            'echo "validate=true" >> "$GITHUB_OUTPUT"',
            "if: steps.summarize.outputs.validate == 'true'",
            "name: multicluster-federation-results",
            "python3 .github/scripts/validate_live_assertions.py --self-test",
            "--artifact multicluster-federation-artifact/live-assertions.json",
            "--suite multicluster-federation",
            "--platform-profile kind-spire-multicluster-federation",
            '--commit "$EXPECTED_COMMIT"',
            "EXPECTED_COMMIT: ${{ github.sha }}",
            "--max-age-seconds 21600",
            "--required-namespace multicluster.",
        },
    },
    ".github/workflows/multicluster-poller-partition-live.yml": {
        "job": "gate",
        "name": "Multicluster Poller Partition Live",
        # Aggregate required check plus emitted-artifact gate. Relevance may
        # skip the expensive live job; validate=true is emitted only after the
        # relevant-and-successful path is positively established so a skipped
        # suite still reports the required check green without demanding an
        # artifact that was never produced.
        "needs": {
            "changes",
            "multicluster-poller-partition-live",
        },
        "contract": {
            '${{ needs.changes.result }}" != "success"',
            '${{ needs.changes.outputs.relevant }}" = "false"',
            '${{ needs.changes.outputs.relevant }}" != "true"',
            '${{ needs.multicluster-poller-partition-live.result }}" != "success"',
            'echo "validate=false" >> "$GITHUB_OUTPUT"',
            'echo "validate=true" >> "$GITHUB_OUTPUT"',
            "if: steps.summarize.outputs.validate == 'true'",
            "name: multicluster-poller-partition-results",
            "python3 .github/scripts/validate_live_assertions.py --self-test",
            "--artifact multicluster-poller-partition-artifact/live-assertions.json",
            "--suite multicluster-poller-partition",
            "--platform-profile kind-spire-toxiproxy-multicluster-pollers",
            '--commit "$EXPECTED_COMMIT"',
            "EXPECTED_COMMIT: ${{ github.sha }}",
            "--max-age-seconds 21600",
            "--required-namespace multicluster_poller.",
            "multicluster_poller.withdrawal.inflight_generation_retired",
            "multicluster_poller.withdrawal.retired_state_not_reinstalled",
        },
    },
    ".github/workflows/fips-build.yml": {
        "job": "fips-build",
        "name": "FIPS Build & Test",
        # Issue #4445 promoted the hosted FIPS aggregate to a required and
        # publish-blocking context. Pin its complete `needs` set and every
        # fail-closed step so a later change cannot keep the check name while
        # dropping a producer, and pin the planner-verdict guards so an
        # unusable relevance output cannot be reported as success.
        # GHSA-cgg3-3m23-23gx: `FIPS Feature Policy` is not itself required,
        # so the aggregate must need it and fail unless it succeeded.
        "needs": {
            "feature-policy",
            "fips-plan",
            "fips-compile",
            "fips-claimed-checks",
            "fips-clippy",
            "fips-test-build",
            "fips-test",
        },
        "contract": {
            "        if: needs.feature-policy.result != 'success'\n",
            "        if: needs.fips-plan.result != 'success'\n",
            "        if: needs.fips-plan.result == 'success' && "
            "needs.fips-plan.outputs.relevant != 'true' && "
            "needs.fips-plan.outputs.relevant != 'false'\n",
            "        if: needs.fips-plan.result == 'success' && "
            "((needs.fips-plan.outputs.scope != 'full' && "
            "needs.fips-plan.outputs.scope != 'compile' && "
            "needs.fips-plan.outputs.scope != 'none') || "
            "(needs.fips-plan.outputs.relevant == 'false' && "
            "needs.fips-plan.outputs.scope != 'none') || "
            "(needs.fips-plan.outputs.relevant == 'true' && "
            "needs.fips-plan.outputs.scope == 'none'))\n",
            "        if: needs.fips-plan.result == 'success' && "
            "github.event_name != 'pull_request' && "
            "(needs.fips-plan.outputs.relevant != 'true' || "
            "needs.fips-plan.outputs.scope != 'full')\n",
            "        if: needs.fips-plan.outputs.relevant == 'true' && "
            "needs.fips-compile.result != 'success'\n",
            "        if: needs.fips-plan.outputs.relevant == 'true' && "
            "(((needs.fips-plan.outputs.scope != 'compile' || "
            "github.event_name != 'pull_request') && "
            "needs.fips-claimed-checks.result != 'success') || "
            "(github.event_name == 'pull_request' && "
            "needs.fips-plan.outputs.scope == 'compile' && "
            "needs.fips-claimed-checks.result != 'skipped' && "
            "needs.fips-claimed-checks.result != 'success'))\n",
            "        if: needs.fips-plan.outputs.relevant == 'true' && "
            "needs.fips-clippy.result != 'success'\n",
            "        if: needs.fips-plan.outputs.relevant == 'true' && "
            "(((needs.fips-plan.outputs.scope != 'compile' || "
            "github.event_name != 'pull_request') && "
            "needs.fips-test-build.result != 'success') || "
            "(github.event_name == 'pull_request' && "
            "needs.fips-plan.outputs.scope == 'compile' && "
            "needs.fips-test-build.result != 'skipped' && "
            "needs.fips-test-build.result != 'success'))\n",
            "        if: needs.fips-plan.outputs.relevant == 'true' && "
            "(((needs.fips-plan.outputs.scope != 'compile' || "
            "github.event_name != 'pull_request') && "
            "needs.fips-test.result != 'success') || "
            "(github.event_name == 'pull_request' && "
            "needs.fips-plan.outputs.scope == 'compile' && "
            "needs.fips-test.result != 'skipped' && "
            "needs.fips-test.result != 'success'))\n",
        },
    },
}

# The artifact validator is only a gate if it is reached with a SHA-pinned
# download and no toolchain step. Pin those properties structurally rather than
# by substring alone.
ARTIFACT_GATE_WORKFLOW = ".github/workflows/multicluster-federation-live.yml"
# Any full-commit pin: the trusted action pin rotation check governs which
# upstream release it is (docs/dependency-policy.md → "Automated action pin
# rotation").
ARTIFACT_GATE_DOWNLOAD_ACTION = re.compile(
    r"(?m)^\s*(?:-\s+)?uses:\s+actions/download-artifact@[0-9a-f]{40}(?:\s+#.*)?$"
)
# The release-blocking `multicluster.*` ids, mirrored from the enforced,
# non-deferred `multicluster-federation` rows of tests/conformance/ga_contract.yaml.
# `tests/conformance/live_contract.rs` asserts set equality between this
# workflow's `--require` list, run.sh's REQUIRED_LIVE_ASSERTIONS, and the
# contract, so a drift in any one of the three fails the hosted suite.
ARTIFACT_GATE_REQUIRED_IDS = {
    "multicluster.spire.federation_ready_a",
    "multicluster.spire.federation_ready_b",
    "multicluster.federation.trust_bundle_exchange",
    "multicluster.spire.workload_entries",
    "multicluster.eastwest.gateway_reachable",
    "multicluster.eastwest.a_to_b_authenticated",
    "multicluster.eastwest.b_to_a_authenticated",
    "multicluster.eastwest.bidirectional_authenticated_traffic",
    "multicluster.eastwest.untrusted_peer_rejected",
    "multicluster.federation.bundle_revoked_rejected",
    "multicluster.federation.trust_restored_recovers",
    "multicluster.eastwest.endpoint_blackhole_when_dest_down",
    "multicluster.eastwest.endpoint_recovers_when_dest_returns",
}

# Issue #7282: `Multicluster Poller Partition Live` publishes the same kind of
# emitted-artifact gate, so it gets the same wiring proof. Its ids mirror the
# `--require` list of its gate (and the DEDICATED_REQUIRED_CHECKS contract).
POLLER_ARTIFACT_GATE_WORKFLOW = (
    ".github/workflows/multicluster-poller-partition-live.yml"
)
POLLER_ARTIFACT_GATE_REQUIRED_IDS = {
    "multicluster_poller.initial.polled_trust_endpoints_installed",
    "multicluster_poller.transient.last_good_retained",
    "multicluster_poller.transient.cache_age_increased",
    "multicluster_poller.endpoint.expired_fail_closed",
    "multicluster_poller.endpoint.remote_target_removed",
    "multicluster_poller.endpoint.recovered_same_generation",
    "multicluster_poller.trust.expired_fail_closed",
    "multicluster_poller.trust.inbound_outbound_recomputed",
    "multicluster_poller.trust.recovered_same_generation",
    "multicluster_poller.metrics.failure_backoff_recovery_bounded",
    "multicluster_poller.metrics.admin_status_parity",
    "multicluster_poller.withdrawal.inflight_generation_retired",
    "multicluster_poller.withdrawal.retired_state_not_reinstalled",
}
# workflow -> (release-contract ids, artifact steps that must be gated on the
# summarize step's positive `validate` output).
ARTIFACT_GATE_CONTRACTS = {
    ARTIFACT_GATE_WORKFLOW: (
        ARTIFACT_GATE_REQUIRED_IDS,
        (
            "name: Checkout Ferrum Edge",
            "name: Download live assertion artifact",
            "name: Validate emitted live assertion artifact",
        ),
    ),
    POLLER_ARTIFACT_GATE_WORKFLOW: (
        POLLER_ARTIFACT_GATE_REQUIRED_IDS,
        (
            "name: Checkout validator",
            "name: Download emitted evidence",
            "name: Validate exact poller boundary contract",
        ),
    ),
}

DEDICATED_WORKFLOW_NAMES = {
    ".github/workflows/coverage.yml": "Coverage",
    ".github/workflows/gateway-api-conformance.yml": "Gateway API Conformance",
    ".github/workflows/mesh-e2e-sidecar-live.yml": (
        "Mesh E2E Sidecar Live Datapath"
    ),
    ".github/workflows/mesh-e2e-service-waypoint-live.yml": (
        "Mesh E2E ServiceWaypoint Live Datapath"
    ),
    ".github/workflows/multicluster-federation-live.yml": (
        "Multicluster Federation Live Datapath"
    ),
    ".github/workflows/multicluster-poller-partition-live.yml": (
        "Multicluster Poller Partition Live"
    ),
    ".github/workflows/fips-build.yml": "FIPS Build Policy",
}

# Every required status check owner must trigger on merge_group. Without that
# trigger a merge queue never receives the required check and deadlocks.
REQUIRED_MERGE_GROUP_WORKFLOWS = {
    ".github/workflows/ci.yml": "Tests",
    ".github/workflows/coverage.yml": "Merge Coverage",
    ".github/workflows/gateway-api-conformance.yml": "Gateway API Conformance",
    ".github/workflows/mesh-e2e-sidecar-live.yml": "Mesh E2E Sidecar Live",
    ".github/workflows/mesh-e2e-service-waypoint-live.yml": (
        "Mesh E2E ServiceWaypoint Live"
    ),
    ".github/workflows/cross-build-policy.yml": "Trusted Cross Build Policy",
    ".github/workflows/multicluster-federation-live.yml": (
        "Multicluster Federation Live"
    ),
    ".github/workflows/multicluster-poller-partition-live.yml": (
        "Multicluster Poller Partition Live"
    ),
    ".github/workflows/ambient-host-udp-live.yml": "Ambient Host UDP Live",
    ".github/workflows/fips-build.yml": "FIPS Build & Test",
}

# Issue #3908 migrated three optional live suites off pull-request-supplied
# `paths:` triggers and onto trusted-base relevance with an always-reporting
# aggregate. They are DELIBERATELY not branch-protection-required: the issue
# says so, `.claude/rules/testing.md` says so, and the whole point of the
# always-reporting aggregate is that an irrelevant run is visibly green rather
# than a required check that never arrives.
#
# Pin the check name out of the required tables so a later change cannot
# quietly promote a 120-minute Kind/eBPF suite into the merge queue; pin the
# canonical input-less `pull_request` / `merge_group: checks_requested` /
# `push: [main]` trigger shape so a quoted or flow-form filter cannot give
# the coverage back; and pin the aggregate job (not a whole-file name /
# `if: always()` search), planner/relevance job, and live job so a decoy
# job cannot satisfy the always-reporting contract. NodeWaypoint's stronger
# step-level aggregate verifier lives in verify_ci_runtime_cache.py; the
# checks here are complementary. CNI/Istio live jobs bind on exact
# `relevant == 'true'`.
OPTIONAL_LIVE_SUITE_WORKFLOWS = {
    ".github/workflows/node-waypoint-ebpf-live.yml": {
        "name": "NodeWaypoint eBPF Live",
        "aggregate_job": "node-waypoint-ebpf-live-gate",
        "planner_job": "production-dockerfile-plan",
        "live_job": "node-waypoint-ebpf-live",
        "relevance_output": "node_waypoint_relevant",
        "live_binding": "not_false",
    },
    ".github/workflows/istio-status-cas-live.yml": {
        "name": "Istio Status CAS Live",
        "aggregate_job": "gate",
        "planner_job": "changes",
        "live_job": "istio-status-cas-live",
        "relevance_output": "relevant",
        "live_binding": "exact_true",
    },
    ".github/workflows/cni-lifecycle-live.yml": {
        "name": "CNI Lifecycle Live",
        "aggregate_job": "gate",
        "planner_job": "changes",
        "live_job": "cni-lifecycle-live",
        "relevance_output": "relevant",
        "live_binding": "exact_true",
    },
}

# Markers that prove merge-group runs bind validation to the synthesized SHA /
# payload base rather than absent pull_request fields or a main-only fallback.
MERGE_GROUP_SHA_CONTRACT_MARKERS = (
    "merge_group",
    "github.event.merge_group.base_sha",
    "merge_group base_sha missing or malformed",
)

# Concurrency keys must distinguish merge-group runs from PR/push/manual lanes.
MERGE_GROUP_CONCURRENCY_MARKERS = (
    "merge_group",
    "merge_group.head_sha",
)

_TEST_JOB_RE = re.compile(r"(?ms)^  test:\n(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)")
_JOB_NEEDS_LIST_RE = re.compile(r"(?m)^    needs:\n(?P<needs>(?:^      - [^\n]+\n)+)")
_JOB_NEEDS_FLOW_RE = re.compile(
    r"(?m)^    needs: \["
    r"(?P<needs>[A-Za-z0-9_-]+(?:, [A-Za-z0-9_-]+)*)"
    r"\]$"
)
_JOB_NEEDS_SCALAR_RE = re.compile(r"(?m)^    needs: ([A-Za-z0-9_-]+)$")
_TOP_LEVEL_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+:")
_EVENT_KEY_RE = re.compile(r"^  [A-Za-z0-9_-]+:")
_PATHS_FILTER_RE = re.compile(r"(?m)^    paths(?:-ignore)?:")
_JOB_IF_ALWAYS_RE = re.compile(r"(?m)^    if: always\(\)$")
_MERGE_GROUP_FILTER_RE = re.compile(r"(?m)^    (?:branches(?:-ignore)?|paths(?:-ignore)?):")
_BINARY_MATRIX_SCRIPT_RE = re.compile(
    r"python3 - <<'PY' >> \"\$GITHUB_OUTPUT\"\n(?P<script>.*?)^          PY\n",
    re.M | re.S,
)
_PUSH_FILTER_RE = re.compile(r"(?m)^    (?:branches-ignore|paths|paths-ignore):")
_PUSH_BRANCHES_RE = re.compile(r"(?m)^    branches:\n(?P<branches>(?:^      - [^\n]+\n?)+)")
_WORKFLOW_NAME_RE = re.compile(r"(?m)^name: ([^\n]+)$")
_REQUIRE_ASSERTION_RE = re.compile(r"--require\s+(\S+)")
_RUNS_ON_UBUNTU_RE = re.compile(r"(?m)^    runs-on: ubuntu-26.04$")
_CONTENTS_WRITE_RE = re.compile(r"(?m)^\s+contents:\s+write\s*$")
_TRUSTED_ACTION_ARCHIVE_RE = re.compile(
    r'(?m)^\s*git archive --format=tar --output="\$archive" '
    r'"\$trusted_ref" -- "\$action_dir"\s*$'
)
_TRUSTED_ACTION_VERIFIER_RE = re.compile(
    r'(?m)^\s*python3 -I "\$verifier" --action-path "\$action_dir" '
    r'--trusted-archive "\$archive"\s*$'
)
_PROPOSED_CHART_CHECKER_RUN_RE = re.compile(r'(?m)^\s*python3 -I "\$proposed"\s*$')
_CHART_CHECKER_RUN_RE = re.compile(r'(?m)^\s*python3 -I "\$checker"\s*$')

EXPECTED_SERVICE_WAYPOINT_GATE_STEP = (
    "      - name: Summarize mesh e2e ServiceWaypoint live result\n"
    "        env:\n"
    "          CHANGES_RESULT: ${{ needs.changes.result }}\n"
    "          RELEVANT: ${{ needs.changes.outputs.relevant }}\n"
    "          LIVE_RESULT: ${{ needs.mesh-e2e-service-waypoint-live.result }}\n"
    "          L7_STATE: ${{ needs.mesh-e2e-service-waypoint-live.outputs.l7_state }}\n"
    "        run: |\n"
    "          {\n"
    '            echo "## Mesh E2E ServiceWaypoint Live"\n'
    '            echo ""\n'
    '          } >> "$GITHUB_STEP_SUMMARY"\n'
    "\n"
    '          if [ "$CHANGES_RESULT" != "success" ]; then\n'
    '            echo "Failed before change detection completed." >> "$GITHUB_STEP_SUMMARY"\n'
    "            exit 1\n"
    "          fi\n"
    "\n"
    '          if [ "$RELEVANT" = "false" ]; then\n'
    '            echo "Skipped live datapath validation: no ServiceWaypoint suite surfaces changed." >> "$GITHUB_STEP_SUMMARY"\n'
    "            exit 0\n"
    "          fi\n"
    "\n"
    '          if [ "$RELEVANT" != "true" ]; then\n'
    '            echo "Change detection returned an invalid relevance result: $RELEVANT." >> "$GITHUB_STEP_SUMMARY"\n'
    "            exit 1\n"
    "          fi\n"
    "\n"
    '          if [ "$LIVE_RESULT" != "success" ]; then\n'
    '            echo "Live datapath validation failed or did not complete: $LIVE_RESULT." >> "$GITHUB_STEP_SUMMARY"\n'
    "            exit 1\n"
    "          fi\n"
    "\n"
    '          case "$L7_STATE" in\n'
    "            present)\n"
    '              echo "Live datapath validation passed: every required service_waypoint.* assertion passed." >> "$GITHUB_STEP_SUMMARY"\n'
    "              ;;\n"
    "            *)\n"
    '              echo "Live job succeeded without ServiceWaypoint L7 active (l7_state=$L7_STATE); failing closed." >> "$GITHUB_STEP_SUMMARY"\n'
    "              exit 1\n"
    "              ;;\n"
    "          esac\n"
)


EXPECTED_SERVICE_WAYPOINT_ON_BLOCK = (
    "on:\n"
    "  workflow_dispatch:\n"
    "  pull_request:\n"
    "  merge_group:\n"
    "    types:\n"
    "      - checks_requested\n"
    "  push:\n"
    "    branches:\n"
    "      - main\n"
)
EXPECTED_SERVICE_WAYPOINT_ON_PARSED = {
    "workflow_dispatch": None,
    "pull_request": None,
    "merge_group": {"types": ["checks_requested"]},
    "push": {"branches": ["main"]},
}
EXPECTED_SERVICE_WAYPOINT_CONCURRENCY_GROUP = (
    "${{ github.event_name == 'pull_request' && "
    "format('mesh-e2e-service-waypoint-live-pr-{0}', github.event.pull_request.number) || "
    "(github.event_name == 'merge_group' && "
    "format('mesh-e2e-service-waypoint-live-merge-group-{0}', github.event.merge_group.head_sha) || "
    "(github.event_name == 'push' && "
    "format('mesh-e2e-service-waypoint-live-push-{0}', github.sha) || "
    "'mesh-e2e-service-waypoint-live-shared')) }}"
)
EXPECTED_SERVICE_WAYPOINT_CONCURRENCY_CANCEL = (
    "${{ github.event_name == 'pull_request' || github.event_name == 'merge_group' }}"
)
EXPECTED_SERVICE_WAYPOINT_CONCURRENCY_BLOCK = (
    "concurrency:\n"
    f"  group: {EXPECTED_SERVICE_WAYPOINT_CONCURRENCY_GROUP}\n"
    f"  cancel-in-progress: {EXPECTED_SERVICE_WAYPOINT_CONCURRENCY_CANCEL}\n"
)

EXPECTED_SERVICE_WAYPOINT_SUITE_STEP = (
    "      - name: Run live ServiceWaypoint mesh e2e suite\n"
    "        id: suite\n"
    "        env:\n"
    '          FERRUM_MESH_E2E_LIVE_ACK_DISPOSABLE: "true"\n'
    '          FERRUM_SKIP_IMAGE_BUILD: "1"\n'
    "          FERRUM_IMAGE_REPOSITORY: ${{ env.FERRUM_IMAGE_REPOSITORY }}\n"
    "          FERRUM_IMAGE_TAG: ${{ env.FERRUM_IMAGE_TAG }}\n"
    "        run: |\n"
    "          set -euo pipefail\n"
    "          tests/k8s/mesh_e2e_service_waypoint/run.sh\n"
    "          state=unknown\n"
    "          if [ -f target/mesh-e2e-service-waypoint/l7-state.txt ]; then\n"
    "            read -r state < target/mesh-e2e-service-waypoint/l7-state.txt || state=unknown\n"
    "          fi\n"
    '          case "$state" in\n'
    "            present|absent) ;;\n"
    "            *) state=unknown ;;\n"
    "          esac\n"
    '          echo "l7_state=$state" >> "$GITHUB_OUTPUT"\n'
    "\n"
)


def check_service_waypoint_aggregate_gate(
    workflow_yml: str, failures: list[str]
) -> None:
    """Structurally verify mesh-e2e-service-waypoint-live.yml's producer and gate."""

    parsed, yaml_avail, yaml_err = _try_yaml_safe_load(workflow_yml)
    yaml_has_defaults = False
    yaml_has_coe = False
    if yaml_avail:
        if yaml_err is not None:
            failures.append(
                f"mesh-e2e-service-waypoint-live.yml must be valid YAML: {yaml_err}"
            )
        elif isinstance(parsed, dict):
            yaml_has_defaults = _yaml_tree_has_key(parsed, frozenset({"defaults"}))
            yaml_has_coe = _yaml_tree_has_key(parsed, frozenset({"continue-on-error"}))

    if _has_explicit_yaml_key(workflow_yml):
        failures.append(
            "mesh-e2e-service-waypoint-live.yml must not use explicit `?` YAML mapping keys"
        )
    if yaml_has_defaults or _section_has_mapping_key(
        workflow_yml, frozenset({"defaults"})
    ):
        failures.append(
            "mesh-e2e-service-waypoint-live.yml must not define workflow-level or job-level `defaults:`"
        )
    if (
        yaml_has_coe
        or _section_has_mapping_key(workflow_yml, frozenset({"continue-on-error"}))
        or "continue-on-error" in workflow_yml
    ):
        failures.append(
            "mesh-e2e-service-waypoint-live.yml must not use continue-on-error in any job or step"
        )
    for forbidden_env in (
        "FERRUM_MESH_E2E_DEPLOY_ONLY",
        "FERRUM_SWP_E2E_ALLOW_L7_ABSENT",
    ):
        if forbidden_env in workflow_yml:
            failures.append(
                f"mesh-e2e-service-waypoint-live.yml must not set {forbidden_env}"
            )
    if not re.search(
        rf"(?m)^{re.escape(EXPECTED_SERVICE_WAYPOINT_ON_BLOCK)}(?:\n|\Z)",
        workflow_yml,
    ):
        failures.append(
            "mesh-e2e-service-waypoint-live.yml must keep exact top-level `on:` "
            "triggers (unconditional pull_request, merge_group checks_requested, "
            "push main, and workflow_dispatch without path filters)"
        )
    if yaml_avail and isinstance(parsed, dict):
        # YAML 1.1 safe_load parses bare `on:` as boolean True.
        on_val = parsed.get("on") if "on" in parsed else parsed.get(True)
        if on_val != EXPECTED_SERVICE_WAYPOINT_ON_PARSED:
            failures.append(
                "mesh-e2e-service-waypoint-live.yml parsed `on:` trigger mapping "
                "must match the exact unconditional trigger contract"
            )
    if not re.search(
        rf"(?m)^{re.escape(EXPECTED_SERVICE_WAYPOINT_CONCURRENCY_BLOCK)}",
        workflow_yml,
    ):
        failures.append(
            "mesh-e2e-service-waypoint-live.yml must keep exact top-level "
            "concurrency block keyed by github.sha on push events so newer main "
            "pushes never cancel pending main release evidence"
        )
    if yaml_avail and isinstance(parsed, dict):
        conc = parsed.get("concurrency")
        if (
            not isinstance(conc, dict)
            or conc.get("group") != EXPECTED_SERVICE_WAYPOINT_CONCURRENCY_GROUP
            or conc.get("cancel-in-progress")
            != EXPECTED_SERVICE_WAYPOINT_CONCURRENCY_CANCEL
        ):
            failures.append(
                "mesh-e2e-service-waypoint-live.yml parsed concurrency.group and "
                "cancel-in-progress must match the exact SHA-keyed push contract"
            )

    live_job = extract_job(workflow_yml, "mesh-e2e-service-waypoint-live")
    if not live_job:
        failures.append(
            "mesh-e2e-service-waypoint-live.yml jobs.mesh-e2e-service-waypoint-live is missing"
        )
    else:
        expected_output_block = (
            "    outputs:\n"
            "      l7_state: ${{ steps.suite.outputs.l7_state }}\n"
        )
        if expected_output_block not in live_job:
            failures.append(
                "mesh-e2e-service-waypoint-live.yml jobs.mesh-e2e-service-waypoint-live "
                "must bind outputs.l7_state directly to steps.suite.outputs.l7_state"
            )
        suite_steps = [
            s
            for s in extract_job_steps(live_job)
            if _extract_step_keys_and_scalars(s)[1].get("id") == "suite"
        ]
        if len(suite_steps) != 1:
            failures.append(
                "mesh-e2e-service-waypoint-live.yml jobs.mesh-e2e-service-waypoint-live "
                "must have exactly one `id: suite` step"
            )
        else:
            suite_step = suite_steps[0]
            s_keys, _s_scalars, s_err = _extract_step_keys_and_scalars(suite_step)
            if (
                s_err is not None
                or s_keys != {"name", "id", "env", "run"}
                or suite_step != EXPECTED_SERVICE_WAYPOINT_SUITE_STEP
            ):
                failures.append(
                    "mesh-e2e-service-waypoint-live.yml jobs.mesh-e2e-service-waypoint-live "
                    "`id: suite` step must run tests/k8s/mesh_e2e_service_waypoint/run.sh "
                    "unconditionally with fail-closed l7_state reporting"
                )

    gate_job = extract_job(workflow_yml, "gate")
    if not gate_job:
        failures.append("mesh-e2e-service-waypoint-live.yml jobs.gate is missing")
        return

    steps = extract_job_steps(gate_job)
    if len(steps) != 1:
        failures.append(
            "mesh-e2e-service-waypoint-live.yml jobs.gate must have exactly one active guard step"
        )
        return

    step = steps[0]
    keys, _scalars, err = _extract_step_keys_and_scalars(step)
    if err is not None or keys != {"name", "env", "run"}:
        failures.append(
            "mesh-e2e-service-waypoint-live.yml jobs.gate step must contain only "
            "{name, env, run} (no if:, shell:, continue-on-error:, or uses:)"
        )
        return

    if step != EXPECTED_SERVICE_WAYPOINT_GATE_STEP:
        failures.append(
            "mesh-e2e-service-waypoint-live.yml jobs.gate guard step must preserve "
            "all fail-closed exit-1 paths (including non-present L7_STATE)"
        )


def extract_test_needs(ci_yml: str) -> set[str]:
    match = _TEST_JOB_RE.search(ci_yml)
    if not match:
        raise RuntimeError("could not find jobs.test in ci.yml")

    body = match.group("body")
    needs_match = _JOB_NEEDS_LIST_RE.search(body)
    if not needs_match:
        raise RuntimeError("could not find jobs.test.needs in ci.yml")

    return {
        line.strip().removeprefix("- ").strip()
        for line in needs_match.group("needs").splitlines()
        if line.strip().startswith("- ")
    }


def extract_job_body(ci_yml: str, job: str) -> str:
    match = re.search(
        rf"(?ms)^  {re.escape(job)}:\n(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        ci_yml,
    )
    if not match:
        raise RuntimeError(f"could not find jobs.{job} in ci.yml")
    return match.group("body")


def extract_job_needs(job_body: str) -> set[str]:
    list_match = _JOB_NEEDS_LIST_RE.search(job_body)
    if list_match:
        return {
            line.strip().removeprefix("- ").strip()
            for line in list_match.group("needs").splitlines()
            if line.strip().startswith("- ")
        }

    inline_match = _JOB_NEEDS_FLOW_RE.search(job_body)
    if inline_match:
        return set(inline_match.group("needs").split(", "))

    scalar_match = _JOB_NEEDS_SCALAR_RE.search(job_body)
    if scalar_match:
        return {scalar_match.group(1)}
    return set()


def job_needs(body: str, dependency: str) -> bool:
    return dependency in extract_job_needs(body)


def workflow_event_body(workflow_yml: str, event: str) -> str | None:
    """Extract one canonical event mapping without crossing the `on` scope."""

    lines = workflow_yml.splitlines(keepends=True)
    on_headers = [
        index for index, line in enumerate(lines) if line.rstrip("\r\n") == "on:"
    ]
    if len(on_headers) != 1:
        return None

    on_start = on_headers[0]
    on_end = next(
        (
            index
            for index in range(on_start + 1, len(lines))
            if _TOP_LEVEL_KEY_RE.match(lines[index])
        ),
        len(lines),
    )
    event_line = f"  {event}:"
    event_headers = [
        index
        for index in range(on_start + 1, on_end)
        if lines[index].rstrip("\r\n") == event_line
    ]
    if len(event_headers) != 1:
        return None

    event_start = event_headers[0]
    event_end = next(
        (
            index
            for index in range(event_start + 1, on_end)
            if _EVENT_KEY_RE.match(lines[index])
        ),
        on_end,
    )
    return "".join(lines[event_start + 1 : event_end])


def _split_job_steps(job_body: str) -> list[str]:
    """Split a job body's `steps:` section into raw per-step YAML chunks."""

    match = re.search(r"(?m)^    steps:\s*$", job_body)
    if not match:
        return []
    steps_text = job_body[match.end() :]
    starts = [m.start() for m in re.finditer(r"(?m)^      - ", steps_text)]
    if not starts:
        return []
    return [
        steps_text[starts[i] : (starts[i + 1] if i + 1 < len(starts) else len(steps_text))]
        for i in range(len(starts))
    ]


def _split_top_level_or(expr: str) -> list[str]:
    """Split a GitHub Actions expression on top-level `||` outside parens/quotes."""

    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_single = False
    text = expr.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "'":
            in_single = not in_single
            buf.append(ch)
            i += 1
        elif not in_single and ch == "(":
            depth += 1
            buf.append(ch)
            i += 1
        elif not in_single and ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
            i += 1
        elif not in_single and depth == 0 and text[i : i + 2] == "||":
            parts.append("".join(buf).strip())
            buf = []
            i += 2
        else:
            buf.append(ch)
            i += 1
    if buf:
        parts.append("".join(buf).strip())
    return parts


def _term_is_exact_gate(term: str, gate: str) -> bool:
    """Return True if a top-level OR term is unconditionally `needs.ci-plan.outputs.<gate> == 'true'`."""

    cleaned = term.strip()
    while cleaned.startswith("(") and cleaned.endswith(")"):
        cleaned = cleaned[1:-1].strip()
    expected = {
        f"needs.ci-plan.outputs.{gate} == 'true'",
        f"'true' == needs.ci-plan.outputs.{gate}",
    }
    return cleaned in expected


def _expr_admits_gate(expr: str, gate: str) -> bool:
    if expr == "ALWAYS":
        return True
    return any(_term_is_exact_gate(term, gate) for term in _split_top_level_or(expr))


def _expr_admits_main_push(expr: str) -> bool:
    if expr == "ALWAYS":
        return True
    for term in _split_top_level_or(expr):
        cleaned = term.strip()
        while cleaned.startswith("(") and cleaned.endswith(")"):
            cleaned = cleaned[1:-1].strip()
        if cleaned in {
            "github.event_name == 'push' && github.ref == 'refs/heads/main'",
            "github.ref == 'refs/heads/main' && github.event_name == 'push'",
        }:
            return True
    return False


def _load_workflow_jobs(ci_yml: str) -> tuple[dict[str, dict[object, object]] | None, str | None]:
    """Parse an entire GitHub Actions workflow via PyYAML and return its `jobs` mapping."""

    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        return None, "PyYAML is required to validate build-test-artifacts consumer wiring"
    try:
        doc = yaml.safe_load(ci_yml)
    except Exception as exc:
        return None, f"unparseable workflow YAML: {exc}"
    if not isinstance(doc, dict):
        return None, "workflow YAML did not parse as a mapping"
    raw_jobs = doc.get("jobs")
    if not isinstance(raw_jobs, dict):
        return None, "workflow YAML is missing a mapping `jobs:` section"
    jobs: dict[str, dict[object, object]] = {}
    for job_id, job_obj in raw_jobs.items():
        if not isinstance(job_obj, dict):
            return None, f"jobs.{job_id} must be a mapping"
        jobs[str(job_id)] = job_obj
    return jobs, None


def _yaml_job_needs(job_obj: dict[object, object]) -> set[str]:
    needs = job_obj.get("needs")
    if isinstance(needs, str):
        return {needs}
    if isinstance(needs, list):
        return {str(item) for item in needs}
    return set()


def test_artifact_consumer_wiring_errors(ci_yml: str) -> list[str]:
    """Verify every consumer download of a build-test-artifacts output is produced."""

    jobs, load_err = _load_workflow_jobs(ci_yml)
    if load_err is not None or jobs is None:
        return [load_err or "failed to parse workflow YAML"]

    errors: list[str] = []
    producer_job = jobs.get("build-test-artifacts")
    if producer_job is None:
        return ["jobs.build-test-artifacts is missing from ci.yml"]
    producer_steps = producer_job.get("steps")
    if not isinstance(producer_steps, list):
        return ["jobs.build-test-artifacts is missing a list `steps:` section"]

    # Map full artifact name -> upload step `if:` expression.
    artifact_upload_if: dict[str, str] = {}
    step_by_name: dict[str, dict[object, object]] = {}
    for step in producer_steps:
        if not isinstance(step, dict):
            errors.append("jobs.build-test-artifacts contains a non-mapping step")
            continue
        step_name = step.get("name")
        if isinstance(step_name, str):
            step_by_name[step_name] = step
        uses = step.get("uses")
        if isinstance(uses, str) and uses.lower().startswith("actions/upload-artifact@"):
            raw_with = step.get("with")
            if isinstance(raw_with, dict) and raw_with.get("name") is not None:
                art_name = str(raw_with["name"]).strip()
                raw_if = step.get("if")
                artifact_upload_if[art_name] = str(raw_if).strip() if raw_if is not None else "ALWAYS"

    expected_artifacts = {
        "ferrum-edge-debug-${{ runner.os }}-${{ runner.arch }}": (
            None,
            ("NEED_FUNCTIONAL", "NEED_HELM_BIN"),
        ),
        "ferrum-cni-debug-${{ runner.os }}-${{ runner.arch }}": (
            None,
            ("NEED_INTEGRATION",),
        ),
        "integration-tests-archive-${{ runner.os }}-${{ runner.arch }}": (
            "Build integration tests archive",
            ("NEED_INTEGRATION",),
        ),
        "functional-tests-archive-${{ runner.os }}-${{ runner.arch }}": (
            "Build functional tests archive",
            ("NEED_FUNCTIONAL",),
        ),
    }
    build_step = step_by_name.get("Build test targets and binaries")
    if build_step is None:
        return ["jobs.build-test-artifacts is missing step `Build test targets and binaries`"]

    raw_build_env = build_step.get("env")
    build_env_dict = raw_build_env if isinstance(raw_build_env, dict) else {}
    build_env: dict[str, str] = {}
    for env_key in ("NEED_INTEGRATION", "NEED_FUNCTIONAL", "NEED_HELM_BIN"):
        if env_key not in build_env_dict or build_env_dict[env_key] is None:
            errors.append(
                f"jobs.build-test-artifacts build step is missing env `{env_key}`"
            )
        else:
            build_env[env_key] = str(build_env_dict[env_key]).strip()

    required_build_branches = (
        (
            'if [ "$NEED_INTEGRATION" = "true" ] && [ "$NEED_FUNCTIONAL" = "true" ]; then',
            "cargo test --no-run --test integration_tests --test functional_tests",
        ),
        (
            'elif [ "$NEED_INTEGRATION" = "true" ]; then',
            "cargo test --no-run --test integration_tests",
        ),
        (
            'elif [ "$NEED_FUNCTIONAL" = "true" ]; then',
            "cargo test --no-run --test functional_tests",
        ),
        (
            'elif [ "$NEED_HELM_BIN" = "true" ]; then',
            "cargo test --no-run --test k8s_istio_status_cas_live",
        ),
    )
    build_run = build_step.get("run")
    build_run_text = build_run if isinstance(build_run, str) else ""
    build_exec_lines = [
        line.strip()
        for line in build_run_text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    for branch_cond, required_cmd in required_build_branches:
        matched_branch = False
        for idx, line in enumerate(build_exec_lines[:-1]):
            if line == branch_cond and build_exec_lines[idx + 1] == required_cmd:
                matched_branch = True
                break
        if not matched_branch:
            errors.append(
                f"jobs.build-test-artifacts build step must execute `{required_cmd}` "
                f"directly under `{branch_cond}`"
            )

    for full_name in expected_artifacts:
        if full_name not in artifact_upload_if:
            errors.append(
                f"jobs.build-test-artifacts is missing upload step for `{full_name}`"
            )

    # Known non-OS-templated main-push consumer downloads (`main-linux-image` on Linux X64).
    main_linux_aliases = {
        "ferrum-edge-debug-Linux-X64": "ferrum-edge-debug-${{ runner.os }}-${{ runner.arch }}",
        "ferrum-cni-debug-Linux-X64": "ferrum-cni-debug-${{ runner.os }}-${{ runner.arch }}",
    }

    # Explicit inventory of all jobs in ci.yml that consume `build-test-artifacts`
    # and the exact canonical artifacts each job downloads.
    expected_consumer_artifacts: dict[str, set[str]] = {
        "test-integration": {
            "integration-tests-archive-${{ runner.os }}-${{ runner.arch }}",
            "ferrum-cni-debug-${{ runner.os }}-${{ runner.arch }}",
        },
        "test-vendor-patches": {
            "integration-tests-archive-${{ runner.os }}-${{ runner.arch }}",
        },
        "test-functional": {
            "ferrum-edge-debug-${{ runner.os }}-${{ runner.arch }}",
            "functional-tests-archive-${{ runner.os }}-${{ runner.arch }}",
        },
        "plugin-hardening-redis-regression": {
            "ferrum-edge-debug-${{ runner.os }}-${{ runner.arch }}",
            "functional-tests-archive-${{ runner.os }}-${{ runner.arch }}",
        },
        "helm-chart": {
            "ferrum-edge-debug-${{ runner.os }}-${{ runner.arch }}",
        },
        "main-linux-image": {
            "ferrum-edge-debug-${{ runner.os }}-${{ runner.arch }}",
            "ferrum-cni-debug-${{ runner.os }}-${{ runner.arch }}",
        },
    }
    discovered_consumers: set[str] = set()

    for job in sorted(set(jobs) | set(expected_consumer_artifacts)):
        if job == "build-test-artifacts":
            continue
        job_obj = jobs.get(job)
        if job_obj is None:
            if job in expected_consumer_artifacts:
                errors.append(f"expected artifact consumer job `{job}` is missing from ci.yml")
            continue
        raw_steps = job_obj.get("steps")
        if raw_steps is None:
            continue
        if not isinstance(raw_steps, list):
            errors.append(f"jobs.{job} has a non-list `steps:` section")
            continue
        gate = PATH_GATED_JOBS.get(job)
        job_artifacts: set[str] = set()
        for step in raw_steps:
            if not isinstance(step, dict):
                errors.append(f"jobs.{job} contains a non-mapping step")
                continue
            uses = step.get("uses")
            if not (isinstance(uses, str) and uses.lower().startswith("actions/download-artifact@")):
                continue
            raw_with = step.get("with")
            if raw_with is None:
                with_map: dict[str, str] = {}
            elif not isinstance(raw_with, dict):
                errors.append(
                    f"jobs.{job} invokes actions/download-artifact with invalid `with:` (`with:` must be a mapping)"
                )
                continue
            else:
                with_map = {
                    str(k): ("" if v is None else str(v))
                    for k, v in raw_with.items()
                }
            if "pattern" in with_map:
                errors.append(
                    f"jobs.{job} downloads artifacts via `pattern: {with_map['pattern']}` instead of an explicit tracked `name:`"
                )
                continue
            if "name" not in with_map:
                errors.append(
                    f"jobs.{job} invokes actions/download-artifact without an explicit `with.name`"
                )
                continue
            raw_name = with_map["name"].strip()
            if not raw_name:
                errors.append(
                    f"jobs.{job} invokes actions/download-artifact with an empty `with.name`"
                )
                continue
            canonical_name = main_linux_aliases.get(raw_name, raw_name)
            if canonical_name not in expected_artifacts:
                if job in expected_consumer_artifacts:
                    errors.append(
                        f"jobs.{job} downloads unrecognized artifact `{raw_name}`"
                    )
                continue
            job_artifacts.add(canonical_name)
            upload_if = artifact_upload_if.get(canonical_name, "")
            archive_step_name, build_vars = expected_artifacts[canonical_name]
            if gate is not None:
                if not _expr_admits_gate(upload_if, gate):
                    errors.append(
                        f"jobs.{job} ({gate}) downloads `{raw_name}`, but "
                        f"jobs.build-test-artifacts upload condition `{upload_if}` does not admit `{gate}`"
                    )
                if archive_step_name is not None:
                    archive_step = step_by_name.get(archive_step_name, {})
                    raw_arch_if = archive_step.get("if")
                    archive_if = str(raw_arch_if).strip() if raw_arch_if is not None else ""
                    if not _expr_admits_gate(archive_if, gate):
                        errors.append(
                            f"jobs.{job} ({gate}) downloads `{raw_name}`, but "
                            f"step `{archive_step_name}` if-condition does not admit `{gate}`"
                        )
                if not any(_expr_admits_gate(build_env.get(var, ""), gate) for var in build_vars):
                    errors.append(
                        f"jobs.{job} ({gate}) downloads `{raw_name}`, but "
                        f"jobs.build-test-artifacts build env {build_vars} does not admit `{gate}`"
                    )
            else:
                # Main-only consumer (`main-linux-image`): verify push-to-main production.
                if not _expr_admits_main_push(upload_if):
                    errors.append(
                        f"jobs.{job} downloads `{raw_name}` on push to main, but "
                        f"upload condition `{upload_if}` does not admit push to main"
                    )
                if not any(_expr_admits_main_push(build_env.get(var, "")) for var in build_vars):
                    errors.append(
                        f"jobs.{job} downloads `{raw_name}` on push to main, but "
                        f"build env {build_vars} does not admit push to main"
                    )
        if job_artifacts:
            discovered_consumers.add(job)
            if job not in expected_consumer_artifacts:
                errors.append(
                    f"untracked job `{job}` downloads build-test-artifacts outputs {sorted(job_artifacts)}; "
                    "add it to expected_consumer_artifacts in verify_required_ci.py"
                )
            elif job_artifacts != expected_consumer_artifacts[job]:
                errors.append(
                    f"jobs.{job} downloaded {sorted(job_artifacts)}, expected "
                    f"{sorted(expected_consumer_artifacts[job])}"
                )
            if "build-test-artifacts" not in _yaml_job_needs(job_obj):
                errors.append(
                    f"jobs.{job} downloads a build-test-artifacts output without needing `build-test-artifacts`"
                )

    for missing_consumer in sorted(set(expected_consumer_artifacts) - discovered_consumers):
        errors.append(
            f"expected artifact consumer job `{missing_consumer}` did not download any tracked artifact"
        )

    return errors


def test_artifact_consumer_wiring_self_test(ci_yml: str) -> list[str]:
    """Mutation self-tests for `test_artifact_consumer_wiring_errors`."""

    failures: list[str] = []
    base_errors = test_artifact_consumer_wiring_errors(ci_yml)
    if base_errors:
        return [f"artifact wiring baseline failed: {base_errors!r}"]

    # 1. Dropping `run_integration` from CNI upload must fail.
    drop_cni = ci_yml.replace(
        "      - name: Upload ferrum-cni binary\n        if: needs.ci-plan.outputs.run_integration == 'true' || ",
        "      - name: Upload ferrum-cni binary\n        if: ",
        1,
    )
    if drop_cni == ci_yml or not test_artifact_consumer_wiring_errors(drop_cni):
        failures.append("artifact wiring verifier must reject missing run_integration on ferrum-cni upload")

    # 2. Narrowing CNI upload with `&&` must fail.
    narrow_cni = ci_yml.replace(
        "      - name: Upload ferrum-cni binary\n        if: needs.ci-plan.outputs.run_integration == 'true'",
        "      - name: Upload ferrum-cni binary\n        if: needs.ci-plan.outputs.run_integration == 'true' && needs.ci-plan.outputs.run_helm == 'true'",
        1,
    )
    if narrow_cni == ci_yml or not test_artifact_consumer_wiring_errors(narrow_cni):
        failures.append("artifact wiring verifier must reject conjunctive narrowing of upload condition")

    # 3. Dropping `build-test-artifacts` from consumer `needs:` must fail.
    drop_needs = ci_yml.replace(
        "    needs: [ci-plan, build-test-artifacts]\n",
        "    needs: [ci-plan]\n",
        1,
    )
    if drop_needs == ci_yml or not test_artifact_consumer_wiring_errors(drop_needs):
        failures.append("artifact wiring verifier must reject a consumer missing needs: build-test-artifacts")

    # 4. Misspelling a download artifact name must fail.
    bad_download = ci_yml.replace(
        "name: ferrum-cni-debug-Linux-X64",
        "name: ferrum-cni-debug-Linux-ARM64",
        1,
    )
    if bad_download == ci_yml or not test_artifact_consumer_wiring_errors(bad_download):
        failures.append("artifact wiring verifier must reject unknown/mismatched download artifact name")

    # 5. Removing integration-only build command must fail (not masked by combined cmd).
    drop_integ_cmd = ci_yml.replace(
        '          elif [ "$NEED_INTEGRATION" = "true" ]; then\n            cargo test --no-run --test integration_tests\n',
        '          elif [ "$NEED_INTEGRATION" = "true" ]; then\n            true\n',
        1,
    )
    if drop_integ_cmd == ci_yml or not test_artifact_consumer_wiring_errors(drop_integ_cmd):
        failures.append("artifact wiring verifier must reject missing integration-only build command")

    # 6. Commenting out functional-only build command must fail.
    comment_func_cmd = ci_yml.replace(
        '          elif [ "$NEED_FUNCTIONAL" = "true" ]; then\n            cargo test --no-run --test functional_tests\n',
        '          elif [ "$NEED_FUNCTIONAL" = "true" ]; then\n            # cargo test --no-run --test functional_tests\n            true\n',
        1,
    )
    if comment_func_cmd == ci_yml or not test_artifact_consumer_wiring_errors(comment_func_cmd):
        failures.append("artifact wiring verifier must reject commented-out functional-only build command")

    # 7. Removing CNI download from test-integration must fail.
    drop_integ_cni_dl = ci_yml.replace(
        "      - name: Download prebuilt ferrum-cni binary\n"
        "        uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n"
        "        with:\n"
        "          name: ferrum-cni-debug-${{ runner.os }}-${{ runner.arch }}\n",
        "      - name: Skip CNI download\n        run: true\n",
        1,
    )
    if drop_integ_cni_dl == ci_yml or not test_artifact_consumer_wiring_errors(drop_integ_cni_dl):
        failures.append("artifact wiring verifier must reject missing ferrum-cni-debug download in test-integration")

    # 8. An underscore-named 7th consumer (including with an inline comment on `steps:`
    # or mixed-case `Actions/Download-Artifact@`) downloading a tracked artifact must fail.
    for label, steps_hdr, uses_line in (
        (
            "underscore-named untracked consumer",
            "    steps:\n",
            "      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n",
        ),
        (
            "commented steps: header on untracked consumer",
            "    steps: # inline comment\n",
            "      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n",
        ),
        (
            "mixed-case Actions/Download-Artifact on untracked consumer",
            "    steps:\n",
            "      - uses: Actions/Download-Artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n",
        ),
    ):
        extra_consumer = (
            ci_yml
            + "\n  extra_consumer:\n"
            + "    runs-on: ubuntu-26.04\n"
            + "    needs: [ci-plan, build-test-artifacts]\n"
            + steps_hdr
            + uses_line
            + "        with:\n"
            + "          name: ferrum-cni-debug-${{ runner.os }}-${{ runner.arch }}\n"
        )
        if not test_artifact_consumer_wiring_errors(extra_consumer):
            failures.append(f"artifact wiring verifier must reject {label}")

    # 9. A consumer downloading via `pattern:` (including glob `?` and a late step `name:`) must fail.
    pattern_download_job = (
        ci_yml
        + "\n  pattern-consumer:\n"
        + "    runs-on: ubuntu-26.04\n"
        + "    needs: [ci-plan, build-test-artifacts]\n"
        + "    steps:\n"
        + "      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n"
        + "        name: Fetch binaries\n"
        + "        with:\n"
        + "          pattern: 'ferrum-cni-debu?-Linux-X64'\n"
    )
    if not test_artifact_consumer_wiring_errors(pattern_download_job):
        failures.append("artifact wiring verifier must reject a consumer using pattern: downloads (even with late step name)")

    # 10. A consumer downloading with empty `with.name: ''`, YAML-escaped space `"\ "`,
    # inline-commented empty name, `pattern :` with YAML spacing, escaped `uses:`,
    # or flow-style `with:` must fail.
    for label, uses_line, with_lines in (
        (
            "empty single-quoted name",
            "      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n",
            "        with:\n          name: ''\n",
        ),
        (
            "empty name with inline comment",
            "      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n",
            "        with:\n          name: '' # Select by pattern\n",
        ),
        (
            "YAML-escaped whitespace name",
            "      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n",
            '        with:\n          name: "\\ " # YAML-escaped space\n',
        ),
        (
            "empty name + spaced pattern key",
            "      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n",
            "        with:\n          name: '' # Select by pattern\n          pattern : 'ferrum-cni-debu?-Linux-X64'\n",
        ),
        (
            "flow-style with pattern",
            "      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n",
            "        with: { pattern: 'ferrum-cni-debu?-Linux-X64' }\n",
        ),
        (
            "escaped uses + flow-style pattern",
            '      - uses: "actions\\x2fdownload-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333"\n',
            "        with: { pattern: 'ferrum-cni-debu?-Linux-X64' }\n",
        ),
    ):
        probe_job = (
            ci_yml
            + "\n  empty-name-consumer:\n"
            + "    runs-on: ubuntu-26.04\n"
            + "    needs: [ci-plan, build-test-artifacts]\n"
            + "    steps:\n"
            + uses_line
            + "        name: Fetch all\n"
            + with_lines
        )
        if not test_artifact_consumer_wiring_errors(probe_job):
            failures.append(f"artifact wiring verifier must reject {label}")

    # 11. Equivalent reversed `||` operands and YAML-continued `uses:` must still pass.
    reversed_if = ci_yml.replace(
        "if: needs.ci-plan.outputs.run_integration == 'true' || needs.ci-plan.outputs.run_vendor_patches == 'true'",
        "if: needs.ci-plan.outputs.run_vendor_patches == 'true' || needs.ci-plan.outputs.run_integration == 'true'",
        1,
    )
    if reversed_if == ci_yml or test_artifact_consumer_wiring_errors(reversed_if):
        failures.append("artifact wiring verifier must accept equivalent reversed || operands")

    continued_uses = ci_yml.replace(
        "      - name: Download prebuilt ferrum-cni binary\n"
        "        uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n",
        '      - name: Download prebuilt ferrum-cni binary\n'
        '        uses: "actions/\\\n'
        '          download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333" # v8\n',
        1,
    )
    if continued_uses == ci_yml or test_artifact_consumer_wiring_errors(continued_uses):
        failures.append("artifact wiring verifier must accept valid YAML backslash-newline continued uses:")

    return failures


_EXPECTED_CI_PLAN_EMISSION_LINES = [
    'mode="$(printf \'%s\\n\' "$plan" | sed -n \'s/^mode=//p\')"',
    'reason="$(printf \'%s\\n\' "$plan" | sed -n \'s/^reason=//p\')"',
    'paths_classifiable="$(printf \'%s\\n\' "$plan" | sed -n \'s/^paths_classifiable=//p\')"',
    'if [ "$paths_classifiable" != "true" ]; then',
    'mode="full"',
    "fi",
    'echo "mode=$mode" >> "$GITHUB_OUTPUT"',
    "for consumer_gate in run_integration run_functional run_plugin_hardening_redis run_helm run_vendor_patches; do",
    'consumer_val="$(printf \'%s\\n\' "$plan" | sed -n "s/^${consumer_gate}=//p")"',
    'if [ "$consumer_val" != "false" ]; then',
    'plan="$(printf \'%s\\n\' "$plan" | grep -v \'^run_artifacts=\'; echo "run_artifacts=true")"',
    "break",
    "fi",
    "done",
    "gate_fallbacks=()",
    f"for gate in {' '.join(JOB_GATE_NAMES)}; do",
    'value="$(printf \'%s\\n\' "$plan" | sed -n "s/^${gate}=//p")"',
    'if [ "$paths_classifiable" != "true" ]; then',
    "value=true",
    'elif [ "$value" != "true" ] && [ "$value" != "false" ]; then',
    "value=true",
    'gate_fallbacks+=("$gate")',
    "fi",
    'printf \'%s=%s\\n\' "$gate" "$value" >> "$GITHUB_OUTPUT"',
    "done",
]


def check_mode_and_granular_opt_in(plan_body: str) -> list[str]:
    """Verify ci-plan opts into granular gates and forces mode=full on bad handshake."""

    errors: list[str] = []
    # Parse `ci-plan` via PyYAML to verify the `id: plan` step actually exists
    # and owns the pinned planner/emission script (so renaming `id: plan` cannot
    # orphan `outputs.*: ${{ steps.plan.outputs.* }}`).
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        return ["PyYAML is required to validate jobs.ci-plan"]
    try:
        parsed_job = yaml.safe_load(plan_body)
    except Exception as exc:
        return [f"jobs.ci-plan YAML is unparseable: {exc}"]
    if not isinstance(parsed_job, dict) or not isinstance(parsed_job.get("steps"), list):
        return ["jobs.ci-plan must declare a mapping with a list `steps:` section"]
    plan_steps = [
        step
        for step in parsed_job["steps"]
        if isinstance(step, dict) and step.get("id") == "plan"
    ]
    if len(plan_steps) != 1:
        errors.append("jobs.ci-plan must declare a single step with `id: plan`")
        plan_step_run = ""
    else:
        raw_run = plan_steps[0].get("run")
        plan_step_run = raw_run if isinstance(raw_run, str) else ""

    plan_step_exec = [
        line.strip()
        for line in plan_step_run.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if not any(
        line.startswith('plan="$(FERRUM_CI_PLAN_GRANULAR_GATES=1 python3 -I ')
        for line in plan_step_exec
    ):
        errors.append(
            "jobs.ci-plan `id: plan` step must pass FERRUM_CI_PLAN_GRANULAR_GATES=1 "
            "on the executable python3 -I planner invocation"
        )
    # Require that the entire `ci-plan` job writes to GITHUB_OUTPUT solely via
    # its four pinned emission lines (prevents pre-planner, post-summary, or
    # post-binary-matrix-heredoc overwrites across all steps of `ci-plan`).
    all_step_exec: list[str] = []
    for step in parsed_job["steps"]:
        if isinstance(step, dict) and isinstance(step.get("run"), str):
            all_step_exec.extend(
                line.strip()
                for line in step["run"].splitlines()
                if line.strip() and not line.strip().startswith("#")
            )
    github_output_lines = [line for line in all_step_exec if "GITHUB_OUTPUT" in line]
    if github_output_lines != [
        'echo "sha=$trusted_base" >> "$GITHUB_OUTPUT"',
        'echo "mode=$mode" >> "$GITHUB_OUTPUT"',
        'printf \'%s=%s\\n\' "$gate" "$value" >> "$GITHUB_OUTPUT"',
        "python3 - <<'PY' >> \"$GITHUB_OUTPUT\"",
    ]:
        errors.append(
            "jobs.ci-plan must only write to GITHUB_OUTPUT via its four pinned "
            f"emission lines (found {github_output_lines!r})"
        )
    # Pin the exact non-blank, non-comment emission section inside `id: plan`
    # from planner output parsing through the gate-emission loop (stopping before
    # `{`), preventing any outer conditional wrapper on `$changed_files`,
    # `$EVENT_NAME`, `$GITHUB_ACTIONS`, or `$paths_classifiable`.
    plan_anchor = '--changed-files "$changed_files")"'
    anchor_idx = plan_step_run.find(plan_anchor)
    if anchor_idx < 0:
        errors.append("jobs.ci-plan `id: plan` step is missing the planner invocation anchor")
    else:
        line_end = plan_step_run.find("\n", anchor_idx)
        script_tail = plan_step_run[line_end + 1 :] if line_end >= 0 else ""
        tail_exec = [
            line.strip()
            for line in script_tail.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        summary_open = tail_exec.index("{") if "{" in tail_exec else -1
        emission_exec = tail_exec[:summary_open] if summary_open >= 0 else tail_exec
        if emission_exec != _EXPECTED_CI_PLAN_EMISSION_LINES:
            errors.append(
                "jobs.ci-plan emission block from planner output parsing through "
                "GITHUB_OUTPUT gate emission must match the exact unconditional "
                "fail-closed sequence"
            )

    return errors


def mode_and_granular_opt_in_self_test(plan_body: str) -> list[str]:
    """Mutation self-tests for `check_mode_and_granular_opt_in`."""

    failures: list[str] = []
    if check_mode_and_granular_opt_in(plan_body):
        return [f"mode/granular baseline failed: {check_mode_and_granular_opt_in(plan_body)!r}"]

    deleted = plan_body.replace(
        '          if [ "$paths_classifiable" != "true" ]; then\n            mode="full"\n          fi\n',
        "",
        1,
    )
    if deleted == plan_body or not check_mode_and_granular_opt_in(deleted):
        failures.append("mode fallback verifier must reject deleting the mode=full fallback block")

    reordered = plan_body.replace(
        '          if [ "$paths_classifiable" != "true" ]; then\n            mode="full"\n          fi\n          echo "mode=$mode" >> "$GITHUB_OUTPUT"\n',
        '          echo "mode=$mode" >> "$GITHUB_OUTPUT"\n          if [ "$paths_classifiable" != "true" ]; then\n            mode="full"\n          fi\n',
        1,
    )
    if reordered == plan_body or not check_mode_and_granular_opt_in(reordered):
        failures.append("mode fallback verifier must reject forcing mode=full after emitting mode")

    comment_only_env = plan_body.replace(
        '          plan="$(FERRUM_CI_PLAN_GRANULAR_GATES=1 python3 -I ',
        '          # plan="$(FERRUM_CI_PLAN_GRANULAR_GATES=1 python3 -I "\n          plan="$(python3 -I ',
        1,
    )
    if comment_only_env == plan_body or not check_mode_and_granular_opt_in(comment_only_env):
        failures.append("granular opt-in verifier must reject FERRUM_CI_PLAN_GRANULAR_GATES=1 only in a comment")

    dropped_consumer = plan_body.replace(
        " run_plugin_hardening_redis ",
        " ",
        1,
    )
    if dropped_consumer == plan_body or not check_mode_and_granular_opt_in(dropped_consumer):
        failures.append("granular opt-in verifier must reject dropping a consumer gate from the transition guard loop")

    explicit_true_only = plan_body.replace(
        'if [ "$consumer_val" != "false" ]; then',
        'if [ "$consumer_val" = "true" ]; then',
        1,
    )
    if explicit_true_only == plan_body or not check_mode_and_granular_opt_in(explicit_true_only):
        failures.append("granular opt-in verifier must reject changing consumer_val != false to = true")

    wrapped_fallback = plan_body.replace(
        "          for consumer_gate in run_integration run_functional run_plugin_hardening_redis run_helm run_vendor_patches; do\n",
        '          if [ "$paths_classifiable" != "true" ]; then\n          for consumer_gate in run_integration run_functional run_plugin_hardening_redis run_helm run_vendor_patches; do\n',
        1,
    ).replace(
        "          done\n\n          gate_fallbacks=()",
        "          done\n          fi\n\n          gate_fallbacks=()",
        1,
    )
    if wrapped_fallback == plan_body or not check_mode_and_granular_opt_in(wrapped_fallback):
        failures.append("granular opt-in verifier must reject wrapping the fallback loop in a conditional")

    # Outer conditional wrapping from before mode emission through after gate_fallbacks=().
    for label, cond in (
        ("paths_classifiable wrapper", '[ "$paths_classifiable" != "true" ]'),
        ("changed_files wrapper", '[ ! -s "$changed_files" ]'),
    ):
        outer_wrapped = plan_body.replace(
            '          if [ "$paths_classifiable" != "true" ]; then\n            mode="full"\n          fi\n',
            f'          if {cond}; then\n          if [ "$paths_classifiable" != "true" ]; then\n            mode="full"\n          fi\n',
            1,
        ).replace(
            "          gate_fallbacks=()\n",
            '          gate_fallbacks=()\n          else\n            printf \'mode=%s\\n\' "$mode" >> "$GITHUB_OUTPUT"\n            gate_fallbacks=()\n          fi\n',
            1,
        )
        if outer_wrapped == plan_body or not check_mode_and_granular_opt_in(outer_wrapped):
            failures.append(f"granular opt-in verifier must reject an outer {label}")

    pre_planner_write = plan_body.replace(
        '          plan="$(FERRUM_CI_PLAN_GRANULAR_GATES=1 python3 -I ',
        '          echo "mode=light" >> "$GITHUB_OUTPUT"\n          plan="$(FERRUM_CI_PLAN_GRANULAR_GATES=1 python3 -I ',
        1,
    )
    if pre_planner_write == plan_body or not check_mode_and_granular_opt_in(pre_planner_write):
        failures.append("granular opt-in verifier must reject extra GITHUB_OUTPUT write before planner")

    post_matrix_write = plan_body.replace(
        '          print("matrix=" + json.dumps({"include": builds}, separators=(",", ":")))\n          PY\n',
        '          print("matrix=" + json.dumps({"include": builds}, separators=(",", ":")))\n          PY\n          echo \'matrix={"include":[]}\' >> "$GITHUB_OUTPUT"\n',
        1,
    )
    if post_matrix_write == plan_body or not check_mode_and_granular_opt_in(post_matrix_write):
        failures.append("granular opt-in verifier must reject extra GITHUB_OUTPUT write after binary-matrix heredoc")

    renamed_plan_id = plan_body.replace("      - id: plan\n", "      - id: plan_renamed\n", 1)
    if renamed_plan_id == plan_body or not check_mode_and_granular_opt_in(renamed_plan_id):
        failures.append("granular opt-in verifier must reject renaming the `id: plan` step")

    return failures


def pull_request_trigger_is_unconditional(workflow_yml: str) -> bool:
    body = workflow_event_body(workflow_yml, "pull_request")
    if body is None:
        # Trusted Cross Build Policy uses pull_request_target instead.
        body = workflow_event_body(workflow_yml, "pull_request_target")
        if body is None:
            return False
    return not _PATHS_FILTER_RE.search(body)


def optional_live_suite_trigger_errors(
    workflow_yml: str, workflow_path: str
) -> list[str]:
    """Require the issue-#3908 canonical live-suite event posture.

    Unlike `pull_request_trigger_is_unconditional`, this rejects
    `pull_request_target`, narrowed `types`, branch/path filters (including
    quoted keys), aliases, flow mappings, extra event directives, and
    malformed or duplicate event blocks. Trusted Cross Build Policy still
    uses the generic helper above.
    """

    errors: list[str] = []
    events = parse_canonical_on_events(workflow_yml)
    if events is None:
        errors.append(
            f"{workflow_path} must declare a single canonical block `on:` "
            "mapping (input-less pull_request, merge_group checks_requested, "
            "push to main; no pull_request_target, quoted keys, flow "
            "mappings, aliases, extra trigger directives, or duplicate "
            "event blocks)"
        )
        return errors
    if "pull_request_target" in events:
        errors.append(
            f"{workflow_path} must not trigger on pull_request_target; "
            "optional live suites require an input-less pull_request event"
        )
    expected_events = {"workflow_dispatch", "pull_request", "merge_group", "push"}
    if set(events) != expected_events:
        errors.append(
            f"{workflow_path} trigger events must be exactly "
            f"{sorted(expected_events)}; extra events must not execute a "
            "candidate-controlled live workflow"
        )
    if events.get("pull_request") != CANONICAL_PULL_REQUEST_BODY:
        errors.append(
            f"{workflow_path} must trigger on every pull request without "
            "path filters, types, or branch restrictions; relevance belongs "
            "to the trusted-base classifier"
        )
    if events.get("merge_group") != CANONICAL_MERGE_GROUP_BODY:
        errors.append(
            f"{workflow_path} must declare merge_group with exactly "
            "types: [checks_requested] so queue-combined commits are "
            "re-evaluated"
        )
    if events.get("push") != CANONICAL_PUSH_MAIN_BODY:
        errors.append(
            f"{workflow_path} must run on every push to main "
            "(branches: [main] only) so a queue-combined regression "
            "surfaces immediately"
        )
    return errors


def check_optional_live_suite_aggregate(
    workflow_yml: str,
    workflow_path: str,
    contract: dict[str, str],
) -> list[str]:
    """Bind the always-reporting aggregate to its intended job block."""

    errors: list[str] = []
    job = contract["aggregate_job"]
    expected_name = contract["name"]
    planner = contract["planner_job"]
    live = contract["live_job"]
    body = extract_job(workflow_yml, job)
    if not body:
        errors.append(
            f"{workflow_path} must declare jobs.{job} as the "
            f"always-reporting aggregate `{expected_name}`"
        )
        return errors
    if not re.search(rf"(?m)^    name: {re.escape(expected_name)}$", body):
        errors.append(
            f"{workflow_path} jobs.{job} must keep the always-reporting "
            f"aggregate `{expected_name}`"
        )
    if not _JOB_IF_ALWAYS_RE.search(body):
        errors.append(
            f"{workflow_path} jobs.{job} aggregate must run with if: always()"
        )
    expected_needs = {planner, live}
    actual_needs = extract_job_needs(body)
    if actual_needs != expected_needs:
        errors.append(
            f"{workflow_path} jobs.{job}.needs must be {sorted(expected_needs)}"
        )
    if contract["live_binding"] != "exact_true":
        return errors

    live_body = extract_job(workflow_yml, live)
    if not live_body:
        errors.append(f"{workflow_path} must declare jobs.{live}")
        return errors
    if extract_job_needs(live_body) != {planner}:
        errors.append(
            f"{workflow_path} jobs.{live}.needs must be exactly [{planner!r}]"
        )
    relevant = f"needs.{planner}.outputs.{contract['relevance_output']}"
    expected_live_if = f"{relevant} == 'true'"
    if job_if(live_body) != expected_live_if:
        errors.append(
            f"{workflow_path} jobs.{live} must run only on exact true "
            f"relevance (`if: {expected_live_if}`)"
        )

    conditions = {
        "planner_failure": f"needs.{planner}.result != 'success'",
        "skip": f"{relevant} == 'false'",
        "malformed": (
            f"needs.{planner}.result == 'success' && {relevant} != 'true' && "
            f"{relevant} != 'false'"
        ),
        "live_failure": f"{relevant} == 'true' && needs.{live}.result != 'success'",
        "live_success": f"{relevant} == 'true' && needs.{live}.result == 'success'",
    }
    steps = job_steps(body)
    if len(steps) != len(conditions):
        errors.append(
            f"{workflow_path} jobs.{job} must contain exactly the five "
            "planner/skip/malformed/live-failure/live-success report steps"
        )
    matched_steps: dict[str, list[str]] = {
        key: [step for step in steps if step_if(step) == condition]
        for key, condition in conditions.items()
    }
    for key, matched in matched_steps.items():
        if len(matched) != 1:
            errors.append(
                f"{workflow_path} jobs.{job} must declare exactly one {key} "
                f"step with `if: {conditions[key]}`"
            )
    for key in ("planner_failure", "malformed", "live_failure"):
        matched = matched_steps[key]
        if matched and not step_run_ends_with_exit(matched[0], 1):
            errors.append(
                f"{workflow_path} jobs.{job} {key} step must terminate with "
                "an effective exit 1"
            )
    return errors


def merge_group_trigger_is_present(workflow_yml: str) -> bool:
    """Return whether the workflow declares an unconditional merge_group trigger."""

    body = workflow_event_body(workflow_yml, "merge_group")
    if body is None:
        return False
    if _MERGE_GROUP_FILTER_RE.search(body):
        return False
    return True


NATIVE_BINARY_TARGETS = (
    "x86_64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
)


def extract_binary_matrix_script(ci_yml: str) -> str:
    """Return the ci-plan Python that selects the native binary matrix."""

    body = extract_job_body(ci_yml, "ci-plan")
    match = _BINARY_MATRIX_SCRIPT_RE.search(body)
    if not match:
        raise RuntimeError("could not find jobs.ci-plan binary-matrix script")
    return textwrap.dedent(match.group("script"))


def load_binary_matrix(script: str, event_name: str) -> list[dict[str, str]]:
    """Execute the checked-in matrix selector with a fake event name."""

    captured: dict[str, object] = {}

    def fake_print(*args: object, **_kwargs: object) -> None:
        text = " ".join(str(arg) for arg in args)
        if text.startswith("matrix="):
            captured["matrix"] = json.loads(text.removeprefix("matrix="))

    previous_event_name = os.environ.get("EVENT_NAME")
    os.environ["EVENT_NAME"] = event_name
    try:
        exec(  # noqa: S102 — deterministic in-repo contract script
            compile(script, "<binary-matrix>", "exec"),
            {"print": fake_print},
        )
    finally:
        if previous_event_name is None:
            os.environ.pop("EVENT_NAME", None)
        else:
            os.environ["EVENT_NAME"] = previous_event_name
    matrix = captured.get("matrix")
    if not isinstance(matrix, dict) or not isinstance(matrix.get("include"), list):
        raise RuntimeError(f"binary-matrix for {event_name} did not emit include[]")
    rows = matrix["include"]
    if not all(isinstance(row, dict) for row in rows):
        raise RuntimeError(f"binary-matrix for {event_name} include rows must be objects")
    return rows  # type: ignore[return-value]


def native_binary_compile_gate_self_test() -> list[str]:
    """Lock merge_group macOS check / Windows link split and cache identity."""

    failures: list[str] = []
    ci_yml = Path(".github/workflows/ci.yml").read_text(encoding="utf-8")
    try:
        script = extract_binary_matrix_script(ci_yml)
        pull_request_rows = load_binary_matrix(script, "pull_request")
        merge_group_rows = load_binary_matrix(script, "merge_group")
        push_rows = load_binary_matrix(script, "push")
    except (RuntimeError, json.JSONDecodeError, SyntaxError, TypeError) as error:
        return [f"native binary matrix contract failed closed: {error}"]

    if [row.get("target") for row in pull_request_rows] != [
        "x86_64-unknown-linux-gnu"
    ]:
        failures.append("pull_request binary matrix must stay Linux x86_64 only")

    merge_targets = [row.get("target") for row in merge_group_rows]
    if merge_targets != list(NATIVE_BINARY_TARGETS):
        failures.append(
            "merge_group binary matrix must keep Linux, both macOS targets, and Windows"
        )
    push_targets = [row.get("target") for row in push_rows]
    if push_targets != ["x86_64-unknown-linux-gnu"]:
        failures.append("push-to-main verification must build Linux x86_64 only")

    build_body = extract_job_body(ci_yml, "build-binaries")
    macos_check_gate = (
        "- name: Check merge-group macOS target\n"
        "        if: github.event_name == 'merge_group' && runner.os == 'macOS'\n"
        "        run: cargo check --features cloud-secrets --profile pr-build "
        "--target ${{ matrix.target }}"
    )
    if macos_check_gate not in build_body:
        failures.append(
            "jobs.build-binaries merge_group macOS must use a static cargo check step"
        )
    native_build_gate = (
        "- name: Build fast verification binary\n"
        "        if: github.event_name != 'merge_group' || runner.os != 'macOS'\n"
        "        run: cargo build --features cloud-secrets --profile pr-build "
        "--target ${{ matrix.target }}"
    )
    if native_build_gate not in build_body:
        failures.append("CI must use linked pr-build binaries on Linux/Windows")
    if "--release" in build_body or "LINUX_GNU_PROFILE: release" in build_body:
        failures.append("CI must not compile production release binaries")
    if 'shared-key: "build-${{ matrix.target }}-prbuild"' not in build_body:
        failures.append("CI verification must use the prbuild cache namespace")
    return failures


def merge_group_self_test() -> list[str]:
    """Deterministic fixtures for merge-queue required-check contracts."""

    failures: list[str] = []

    # Absent pull_request payload must not be treated as a path-gated event by
    # the planners once merge_group is selected.
    from coverage_plan import select_mode as coverage_select_mode
    from coverage_plan import select_plan as coverage_select_plan
    from pr_ci_plan import select_job_gates, select_mode as pr_select_mode

    mode, _ = pr_select_mode("merge_group", [])
    if mode != "full":
        failures.append("empty merge_group change set must fail closed to full CI")
    mode, _ = pr_select_mode(
        "merge_group",
        ["docs/admin_api.md", "src/proxy/mod.rs"],
    )
    if mode != "full":
        failures.append("multi-PR merge_group with code paths must stay full CI")
    mode, _ = pr_select_mode("merge_group", ["docs/admin_api.md"])
    if mode != "light":
        failures.append("docs-only merge_group should remain path-gated light CI")
    gates = select_job_gates("merge_group", [])
    if not all(gates.values()):
        failures.append("empty merge_group gates must fail closed to all suites")
    gates = select_job_gates("merge_group", ["README.md"])
    if any(gates.values()):
        failures.append("irrelevant merge_group paths must not force live suites")
    mode, _ = coverage_select_mode("merge_group", [])
    if mode != "full":
        failures.append("empty merge_group coverage must fail closed to full")
    mode, _ = coverage_select_mode("merge_group", ["docs/configuration.md"])
    if mode != "skip":
        failures.append("irrelevant merge_group coverage paths should skip")
    # Instrumented coverage is main-only: source changes skip on merge_group
    # and pull_request alike, controller edits and unavailable diffs still
    # fail closed to the full matrix, and every push runs the full matrix.
    admin_plan = coverage_select_plan("merge_group", ["src/admin/mod.rs"])
    if admin_plan.mode != "skip" or admin_plan.shards:
        failures.append("merge_group source coverage must skip the instrumented shards")
    plugin_plan = coverage_select_plan("merge_group", ["src/plugins/cors.rs"])
    if plugin_plan.mode != "skip":
        failures.append("merge_group plugin coverage must skip the instrumented shards")
    controller_plan = coverage_select_plan(
        "merge_group", [".github/scripts/coverage_plan.py"]
    )
    if controller_plan.mode != "full":
        failures.append("merge_group coverage controller edits must run the full matrix")
    hostile_plan = coverage_select_plan("merge_group", ["src/admin/../cli.rs"])
    if hostile_plan.mode != "full":
        failures.append("hostile merge_group coverage paths must fail closed to full")
    main_plan = coverage_select_plan("push", ["src/admin/mod.rs"])
    if main_plan.mode != "full":
        failures.append("push coverage must stay on the full shard matrix")

    # Synthetic workflow snippets: path filters / concurrency / fork-safe base.
    bare_pr_only = "on:\n  pull_request:\n"
    if merge_group_trigger_is_present(bare_pr_only):
        failures.append("pull_request-only workflow must not report merge_group")
    with_merge_group = (
        "on:\n  pull_request:\n  merge_group:\n    types:\n      - checks_requested\n"
    )
    if not merge_group_trigger_is_present(with_merge_group):
        failures.append("checks_requested merge_group trigger must be accepted")
    path_filtered = (
        "on:\n  merge_group:\n    paths:\n      - src/**\n"
    )
    if merge_group_trigger_is_present(path_filtered):
        failures.append("path-filtered merge_group must be rejected")
    failures.extend(native_binary_compile_gate_self_test())
    branches_filtered = (
        "on:\n  merge_group:\n    branches:\n      - main\n"
    )
    if merge_group_trigger_is_present(branches_filtered):
        failures.append("branches-restricted merge_group must be rejected")

    # A merge queue admits a pull request only after its required checks have
    # already passed on the pull request itself, so every required owner must
    # also report unconditionally on the PR event it uses. Trusted Cross Build
    # Policy reports through `pull_request_target`, not `pull_request`.
    target_only = "on:\n  pull_request_target:\n    branches:\n      - main\n"
    if not pull_request_trigger_is_unconditional(target_only):
        failures.append(
            "pull_request_target-only workflow must count as an unconditional "
            "pull-request trigger"
        )
    target_path_filtered = (
        "on:\n  pull_request_target:\n    paths:\n      - src/**\n"
    )
    if pull_request_trigger_is_unconditional(target_path_filtered):
        failures.append("path-filtered pull_request_target must be rejected")
    no_pr_trigger = "on:\n  push:\n    branches:\n      - main\n"
    if pull_request_trigger_is_unconditional(no_pr_trigger):
        failures.append("workflow without any pull-request trigger must be rejected")

    # Fork-origin PR provenance still uses base_ref charset validation in the
    # frozen live-suite contract; merge_group uses payload base_sha instead.
    relevance = Path(
        ".github/workflows/mesh-e2e-sidecar-live.yml"
    ).read_text(encoding="utf-8")
    for marker in (
        'elif [ "$EVENT_NAME" = "merge_group" ]; then',
        "MERGE_BASE_SHA: ${{ github.event.merge_group.base_sha }}",
        'github.base_ref',
        "^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$",
    ):
        if marker not in relevance:
            failures.append(
                f"mesh live relevance contract missing merge_group/fork marker {marker!r}"
            )

    cross = Path(".github/workflows/cross-build-policy.yml").read_text(encoding="utf-8")
    for marker in (
        "pull_request_target:",
        "merge_group:",
        "contents: read",
        'EVENT_NAME: ${{ github.event_name }}',
        'unsupported event',
        "persist-credentials: false",
        "github.event.merge_group.base_sha",
        "github.event.merge_group.head_sha",
    ):
        if marker not in cross:
            failures.append(f"cross-build policy missing merge_group safety marker {marker!r}")

    return failures


_OPTIONAL_CANONICAL_ON = (
    "on:\n"
    "  workflow_dispatch:\n"
    "  pull_request:\n"
    "  merge_group:\n"
    "    types:\n"
    "      - checks_requested\n"
    "  push:\n"
    "    branches:\n"
    "      - main\n"
)

_CNI_OPTIONAL_CONTRACT = OPTIONAL_LIVE_SUITE_WORKFLOWS[
    ".github/workflows/cni-lifecycle-live.yml"
]


def _cni_aggregate_steps(
    *,
    skip_condition: str = "needs.changes.outputs.relevant == 'false'",
    malformed_condition: str = (
        "needs.changes.result == 'success' && "
        "needs.changes.outputs.relevant != 'true' && "
        "needs.changes.outputs.relevant != 'false'"
    ),
    live_failure_condition: str = (
        "needs.changes.outputs.relevant == 'true' && "
        "needs.cni-lifecycle-live.result != 'success'"
    ),
    planner_run: str = "exit 1",
) -> str:
    return (
        "      - name: Fail when CNI planning fails\n"
        "        if: needs.changes.result != 'success'\n"
        f"        run: {planner_run}\n"
        "      - name: Skip CNI for unrelated changes\n"
        f"        if: {skip_condition}\n"
        "        run: echo skip\n"
        "      - name: Fail on malformed CNI relevance\n"
        f"        if: {malformed_condition}\n"
        "        run: exit 1\n"
        "      - name: Fail when CNI live did not succeed\n"
        f"        if: {live_failure_condition}\n"
        "        run: exit 1\n"
        "      - name: Report CNI live success\n"
        "        if: needs.changes.outputs.relevant == 'true' && "
        "needs.cni-lifecycle-live.result == 'success'\n"
        "        run: echo pass\n"
    )


def _cni_like_workflow(
    *,
    extra_jobs: str = "",
    gate_name: str = "CNI Lifecycle Live",
    gate_if: str = "always()",
    needs: str | None = None,
    steps: str | None = None,
    live_if: str = "needs.changes.outputs.relevant == 'true'",
) -> str:
    if needs is None:
        needs = "      - changes\n      - cni-lifecycle-live\n"
    if steps is None:
        steps = _cni_aggregate_steps()
    return (
        f"{_OPTIONAL_CANONICAL_ON}\n"
        "jobs:\n"
        f"{extra_jobs}"
        "  changes:\n"
        "    outputs:\n"
        "      relevant: ${{ steps.filter.outputs.relevant }}\n"
        "  cni-lifecycle-live:\n"
        f"    if: {live_if}\n"
        "    needs: changes\n"
        "    steps:\n"
        "      - run: echo live\n"
        "  gate:\n"
        f"    name: {gate_name}\n"
        "    needs:\n"
        f"{needs}"
        f"    if: {gate_if}\n"
        "    steps:\n"
        f"{steps}"
    )


def optional_live_suite_self_test() -> list[str]:
    """Fixtures for issue-#3908 optional trigger and aggregate contracts."""

    failures: list[str] = []
    source = "self-test-optional.yml"

    if optional_live_suite_trigger_errors(_OPTIONAL_CANONICAL_ON, source):
        failures.append(
            "canonical optional live-suite trigger must be accepted: "
            + "; ".join(optional_live_suite_trigger_errors(_OPTIONAL_CANONICAL_ON, source))
        )

    target_only = "on:\n  pull_request_target:\n    branches:\n      - main\n"
    target_errors = optional_live_suite_trigger_errors(target_only, source)
    if not any("must not trigger on pull_request_target" in item for item in target_errors):
        failures.append("optional suite must reject pull_request_target")

    typed_pr = (
        "on:\n"
        "  pull_request:\n"
        "    types:\n"
        "      - opened\n"
        "  merge_group:\n"
        "    types:\n"
        "      - checks_requested\n"
        "  push:\n"
        "    branches:\n"
        "      - main\n"
    )
    typed_errors = optional_live_suite_trigger_errors(typed_pr, source)
    if not any("without path filters, types, or branch restrictions" in item for item in typed_errors):
        failures.append("optional suite must reject narrowed pull_request types")

    quoted_paths = (
        "on:\n"
        "  pull_request:\n"
        '    "paths":\n'
        "      - src/**\n"
        "  merge_group:\n"
        "    types:\n"
        "      - checks_requested\n"
        "  push:\n"
        "    branches:\n"
        "      - main\n"
    )
    quoted_errors = optional_live_suite_trigger_errors(quoted_paths, source)
    if not any("without path filters, types, or branch restrictions" in item for item in quoted_errors):
        failures.append("optional suite must reject quoted pull_request paths")

    flow_pr = (
        "on:\n"
        "  pull_request: {paths: [src/**]}\n"
        "  merge_group:\n"
        "    types:\n"
        "      - checks_requested\n"
        "  push:\n"
        "    branches:\n"
        "      - main\n"
    )
    flow_errors = optional_live_suite_trigger_errors(flow_pr, source)
    if not any("canonical block `on:`" in item for item in flow_errors):
        failures.append("optional suite must reject flow-form pull_request filters")

    alias_pr = (
        "on:\n"
        "  pull_request: &pr\n"
        "  merge_group: *pr\n"
        "  push:\n"
        "    branches:\n"
        "      - main\n"
    )
    alias_errors = optional_live_suite_trigger_errors(alias_pr, source)
    if not any("canonical block `on:`" in item for item in alias_errors):
        failures.append("optional suite must reject aliased trigger mappings")

    extra_merge_types = (
        "on:\n"
        "  pull_request:\n"
        "  merge_group:\n"
        "    types:\n"
        "      - checks_requested\n"
        "      - requested\n"
        "  push:\n"
        "    branches:\n"
        "      - main\n"
    )
    extra_types_errors = optional_live_suite_trigger_errors(extra_merge_types, source)
    if not any("merge_group with exactly" in item for item in extra_types_errors):
        failures.append("optional suite must reject extra merge_group types")

    duplicate_pr = (
        "on:\n"
        "  pull_request:\n"
        "  pull_request:\n"
        "  merge_group:\n"
        "    types:\n"
        "      - checks_requested\n"
        "  push:\n"
        "    branches:\n"
        "      - main\n"
    )
    duplicate_errors = optional_live_suite_trigger_errors(duplicate_pr, source)
    if not any("canonical block `on:`" in item for item in duplicate_errors):
        failures.append("optional suite must reject duplicate pull_request blocks")

    extra_event = _OPTIONAL_CANONICAL_ON.replace(
        "  pull_request:\n",
        "  schedule:\n    - cron: '0 0 * * *'\n  pull_request:\n",
    )
    extra_event_errors = optional_live_suite_trigger_errors(extra_event, source)
    if not any("trigger events must be exactly" in item for item in extra_event_errors):
        failures.append("optional suite must reject extra trigger events")

    good_aggregate = check_optional_live_suite_aggregate(
        _cni_like_workflow(), source, _CNI_OPTIONAL_CONTRACT
    )
    if good_aggregate:
        failures.append(
            "canonical optional aggregate must be accepted: "
            + "; ".join(good_aggregate)
        )

    split_spoof = _cni_like_workflow(
        extra_jobs=(
            "  decoy-name:\n"
            "    name: CNI Lifecycle Live\n"
            "  decoy-always:\n"
            "    if: always()\n"
        ),
        gate_name="Not The Aggregate",
        gate_if="success()",
    )
    split_errors = check_optional_live_suite_aggregate(
        split_spoof, source, _CNI_OPTIONAL_CONTRACT
    )
    if not (
        any("must keep the always-reporting aggregate" in item for item in split_errors)
        and any("must run with if: always()" in item for item in split_errors)
    ):
        failures.append(
            "optional aggregate must reject a split name/always spoof on decoy jobs"
        )

    severed = _cni_like_workflow(needs="      - changes\n")
    severed_errors = check_optional_live_suite_aggregate(
        severed, source, _CNI_OPTIONAL_CONTRACT
    )
    if not any(".needs must be" in item for item in severed_errors):
        failures.append("optional aggregate must reject a severed needs list")

    loose = _cni_like_workflow(
        steps=_cni_aggregate_steps(
            skip_condition="needs.changes.outputs.relevant != 'true'",
            malformed_condition="needs.changes.outputs.relevant != 'true'",
        )
    )
    loose_errors = check_optional_live_suite_aggregate(
        loose, source, _CNI_OPTIONAL_CONTRACT
    )
    if not (
        any("exactly one skip step" in item for item in loose_errors)
        and any("exactly one malformed step" in item for item in loose_errors)
    ):
        failures.append(
            "optional aggregate must reject loose malformed-verdict handling"
        )

    loose_live = _cni_like_workflow(
        live_if="needs.changes.outputs.relevant != 'false'"
    )
    loose_live_errors = check_optional_live_suite_aggregate(
        loose_live, source, _CNI_OPTIONAL_CONTRACT
    )
    if not any("must run only on exact true relevance" in item for item in loose_live_errors):
        failures.append("optional live job must reject non-false relevance binding")

    inert_exit = _cni_like_workflow(
        steps=_cni_aggregate_steps(planner_run="echo 'exit 1'")
    )
    inert_exit_errors = check_optional_live_suite_aggregate(
        inert_exit, source, _CNI_OPTIONAL_CONTRACT
    )
    if not any("effective exit 1" in item for item in inert_exit_errors):
        failures.append("optional aggregate must reject inert exit text")

    real_block_run = (
        "|\n"
        "          {\n"
        '            echo "## CNI Lifecycle Live"\n'
        '            echo ""\n'
        '            echo "Failed before change detection completed."\n'
        '          } >> "$GITHUB_STEP_SUMMARY"\n'
        "          exit 1"
    )
    real_block = _cni_like_workflow(
        steps=_cni_aggregate_steps(planner_run=real_block_run)
    )
    real_block_errors = check_optional_live_suite_aggregate(
        real_block, source, _CNI_OPTIONAL_CONTRACT
    )
    if real_block_errors:
        failures.append(
            "optional aggregate must accept a real `run: |` block that ends "
            "with exit 1: " + "; ".join(real_block_errors)
        )

    comment_only = _cni_like_workflow(
        steps=_cni_aggregate_steps(
            planner_run="|\n          # exit 1\n          echo skip"
        )
    )
    comment_only_errors = check_optional_live_suite_aggregate(
        comment_only, source, _CNI_OPTIONAL_CONTRACT
    )
    if not any("effective exit 1" in item for item in comment_only_errors):
        failures.append("optional aggregate must reject a comment-only exit mention")

    non_terminal = _cni_like_workflow(
        steps=_cni_aggregate_steps(
            planner_run="|\n          exit 1\n          echo still running"
        )
    )
    non_terminal_errors = check_optional_live_suite_aggregate(
        non_terminal, source, _CNI_OPTIONAL_CONTRACT
    )
    if not any("effective exit 1" in item for item in non_terminal_errors):
        failures.append("optional aggregate must reject a non-terminal exit")

    folded = _cni_like_workflow(
        steps=_cni_aggregate_steps(
            planner_run=">\n          echo summary\n          exit 1"
        )
    )
    folded_errors = check_optional_live_suite_aggregate(
        folded, source, _CNI_OPTIONAL_CONTRACT
    )
    if not any("effective exit 1" in item for item in folded_errors):
        failures.append("optional aggregate must reject a folded `run: >` block")

    return failures


# ci-plan treats paths_classifiable as a trust/transport version handshake.
# Unless the flag is exactly true, every published job gate is forced on
# before $GITHUB_OUTPUT emission so an older newline-only trusted-base
# planner cannot honor syntactically valid false Helm/eBPF/secrets/PKCS values from
# a NUL changed-file stream.
CLASSIFIABLE_HANDSHAKE_SUMMARY = (
    "The planner did not prove a classifiable NUL stream; every job gate was "
    "scheduled fail-closed."
)
CLASSIFIABLE_HANDSHAKE_GATE_BLOCK = (
    '            if [ "$paths_classifiable" != "true" ]; then\n'
    "              value=true\n"
    '            elif [ "$value" != "true" ] && [ "$value" != "false" ]; then\n'
    "              value=true\n"
)
CLASSIFIABLE_HANDSHAKE_SUMMARY_BLOCK = (
    '              if [ "$paths_classifiable" != "true" ]; then\n'
    "                value=true\n"
    '              elif [ "$value" != "true" ] && [ "$value" != "false" ]; then\n'
    "                value=true\n"
)
GATE_OUTPUT_WRITE = 'printf \'%s=%s\\n\' "$gate" "$value" >> "$GITHUB_OUTPUT"'
PARSE_ONLY_GATE_BLOCK = (
    '            if [ "$value" != "true" ] && [ "$value" != "false" ]; then\n'
    "              value=true\n"
)
JOB_GATE_FOR_LOOP = "for gate in " + " ".join(JOB_GATE_NAMES) + "; do"


def resolve_planner_gate(paths_classifiable: str, value: str) -> str:
    """Honor a planner gate only after a successful classifiable handshake.

    Any paths_classifiable value other than exactly ``true`` — including a
    missing flag from an old trusted-base planner, explicit ``false``, and
    malformed tokens — force-runs the gate. Invalid or missing individual
    outputs still fail closed to true after a successful handshake.
    """

    if paths_classifiable != "true":
        return "true"
    if value in {"true", "false"}:
        return value
    return "true"


def check_classifiable_handshake(ci_plan_body: str) -> list[str]:
    """Reject a ci-plan that parses the handshake flag but still honors false gates."""

    errors: list[str] = []
    if JOB_GATE_FOR_LOOP not in ci_plan_body:
        errors.append(
            "jobs.ci-plan must iterate every JOB_GATE_NAMES output in one loop"
        )
    if 's/^paths_classifiable=//p' not in ci_plan_body:
        errors.append(
            "jobs.ci-plan must parse paths_classifiable from the planner plan"
        )

    output_at = ci_plan_body.find(GATE_OUTPUT_WRITE)
    if output_at == -1:
        errors.append(
            "jobs.ci-plan must emit each job gate to $GITHUB_OUTPUT before "
            "the step summary"
        )
        return errors

    prefix = ci_plan_body[:output_at]
    if 's/^paths_classifiable=//p' not in prefix:
        errors.append(
            "jobs.ci-plan must parse paths_classifiable before emitting job gates"
        )
    if JOB_GATE_FOR_LOOP not in prefix:
        errors.append(
            "jobs.ci-plan must force every published job gate in the "
            "$GITHUB_OUTPUT loop"
        )
    if CLASSIFIABLE_HANDSHAKE_GATE_BLOCK not in prefix:
        errors.append(
            "jobs.ci-plan must treat paths_classifiable as a trust/transport "
            "version handshake and force every job gate true unless the flag "
            "is exactly true, before $GITHUB_OUTPUT emission"
        )
    if CLASSIFIABLE_HANDSHAKE_SUMMARY_BLOCK not in ci_plan_body[output_at:]:
        errors.append(
            "jobs.ci-plan must apply the same classifiable handshake to the "
            "step-summary gate table"
        )
    if CLASSIFIABLE_HANDSHAKE_SUMMARY not in ci_plan_body:
        errors.append(
            "jobs.ci-plan must summarize a failed classifiable handshake with "
            "the canned fail-closed reason and must not interpolate hostile bytes"
        )
    if "$" in CLASSIFIABLE_HANDSHAKE_SUMMARY or "`" in CLASSIFIABLE_HANDSHAKE_SUMMARY:
        errors.append("classifiable handshake summary must stay a canned constant")

    # A workflow that only lists files when the flag is true, but still writes
    # planner false values to $GITHUB_OUTPUT, must not satisfy this contract.
    if (
        '[ "$paths_classifiable" = "true" ]' in ci_plan_body
        and CLASSIFIABLE_HANDSHAKE_GATE_BLOCK not in prefix
    ):
        errors.append(
            "jobs.ci-plan must not honor old-planner false gates merely because "
            "it parses paths_classifiable for the step summary"
        )
    return errors


def classifiable_handshake_self_test(ci_plan_body: str) -> list[str]:
    """Static fixtures proving old-planner, false, malformed, and safe-true behavior."""

    failures: list[str] = []
    if set(PATH_GATED_JOBS.values()) != set(JOB_GATE_NAMES):
        failures.append("PATH_GATED_JOBS must publish every JOB_GATE_NAMES output")

    handshake_cases = (
        ("old-planner/no-flag", "", "false", "true"),
        ("old-planner/no-flag-true-gate", "", "true", "true"),
        ("explicit-false-flag", "false", "false", "true"),
        ("explicit-false-flag-true-gate", "false", "true", "true"),
        ("malformed-TRUE", "TRUE", "false", "true"),
        ("malformed-True", "True", "false", "true"),
        ("malformed-1", "1", "false", "true"),
        ("malformed-yes", "yes", "false", "true"),
        ("malformed-empty-token", " ", "false", "true"),
        ("safe-true-narrow-false", "true", "false", "false"),
        ("safe-true-narrow-true", "true", "true", "true"),
        ("safe-true-missing-value", "true", "", "true"),
        ("safe-true-invalid-value", "true", "maybe", "true"),
    )
    for label, flag, value, expected in handshake_cases:
        actual = resolve_planner_gate(flag, value)
        if actual != expected:
            failures.append(
                f"{label}: expected gate {expected!r} for "
                f"paths_classifiable={flag!r} value={value!r}, got {actual!r}"
            )

    production_errors = check_classifiable_handshake(ci_plan_body)
    if production_errors:
        failures.extend(production_errors)
        return failures

    parse_only = ci_plan_body.replace(
        CLASSIFIABLE_HANDSHAKE_GATE_BLOCK, PARSE_ONLY_GATE_BLOCK, 1
    )
    parse_only_errors = check_classifiable_handshake(parse_only)
    if not parse_only_errors:
        failures.append(
            "handshake verifier must reject a workflow that parses "
            "paths_classifiable but still honors old-planner false gate values"
        )
    elif not any("exactly true" in error for error in parse_only_errors):
        failures.append(
            "handshake verifier must reject parse-only workflows for honoring "
            "false gates rather than for an unrelated contract"
        )

    # The pre-handshake substring check used for step-summary listing is not
    # enough: the parse-only mutation still lists files only when the flag is
    # true, which is the gap this handshake exists to close.
    if '[ "$paths_classifiable" = "true" ]' not in parse_only:
        failures.append("parse-only mutation must still parse paths_classifiable")

    explicit_false = ci_plan_body.replace(
        CLASSIFIABLE_HANDSHAKE_GATE_BLOCK,
        CLASSIFIABLE_HANDSHAKE_GATE_BLOCK.replace(
            '[ "$paths_classifiable" != "true" ]; then',
            '[ "$paths_classifiable" = "" ]; then',
            1,
        ),
        1,
    )
    if not check_classifiable_handshake(explicit_false):
        failures.append(
            "handshake verifier must reject a workflow that force-runs only a "
            "missing flag and still honors explicit paths_classifiable=false"
        )

    malformed = ci_plan_body.replace(
        CLASSIFIABLE_HANDSHAKE_GATE_BLOCK,
        CLASSIFIABLE_HANDSHAKE_GATE_BLOCK.replace(
            '[ "$paths_classifiable" != "true" ]; then',
            '[ "$paths_classifiable" != "true" ] && [ "$paths_classifiable" != "TRUE" ]; then',
            1,
        ),
        1,
    )
    if not check_classifiable_handshake(malformed):
        failures.append(
            "handshake verifier must reject a workflow that treats malformed "
            "paths_classifiable tokens as classifiable"
        )

    swapped = ci_plan_body.replace(
        CLASSIFIABLE_HANDSHAKE_GATE_BLOCK
        + "              gate_fallbacks+=(\"$gate\")\n"
        + "            fi\n"
        + f"            {GATE_OUTPUT_WRITE}\n",
        f"            {GATE_OUTPUT_WRITE}\n"
        + CLASSIFIABLE_HANDSHAKE_GATE_BLOCK
        + "              gate_fallbacks+=(\"$gate\")\n"
        + "            fi\n",
        1,
    )
    if swapped == ci_plan_body:
        failures.append(
            "handshake self-test could not relocate the $GITHUB_OUTPUT write "
            "after the classifiable handshake"
        )
    elif not check_classifiable_handshake(swapped):
        failures.append(
            "handshake verifier must reject forcing job gates only after "
            "$GITHUB_OUTPUT emission"
        )

    return failures


def main_push_trigger_is_unconditional(workflow_yml: str) -> bool:
    """Return whether every push to main starts this workflow."""

    body = workflow_event_body(workflow_yml, "push")
    if body is None:
        return False
    if _PUSH_FILTER_RE.search(body):
        return False
    branches = _PUSH_BRANCHES_RE.search(body)
    if not branches:
        return False
    configured = {
        line.strip().removeprefix("- ").strip("'\"")
        for line in branches.group("branches").splitlines()
        if line.strip().startswith("- ")
    }
    return configured == {"main"}


def workflow_has_exact_name(workflow_yml: str, expected: str) -> bool:
    names = _WORKFLOW_NAME_RE.findall(workflow_yml)
    if len(names) != 1:
        return False
    actual = names[0].strip()
    if len(actual) >= 2 and actual[0] == actual[-1] and actual[0] in "'\"":
        actual = actual[1:-1]
    return actual == expected


def extract_required_assertion_ids(gate_body: str) -> set[str]:
    """Return the `--require <id>` arguments the artifact gate passes."""

    return set(_REQUIRE_ASSERTION_RE.findall(gate_body))


def validate_artifact_gate_wiring() -> list[str]:
    """Prove the emitted-artifact gate is wired, pinned, and fail-closed.

    A `Multicluster Federation Live` check that merely reports the live job's
    conclusion cannot see what the run published. These checks fail the hosted
    `Verify required CI aggregate wiring` step if a later change keeps the
    required check name while removing the download, the validator, the exact
    commit binding, or an id from the release contract.
    """

    errors: list[str] = []
    for workflow_path, (required, step_markers) in sorted(
        ARTIFACT_GATE_CONTRACTS.items()
    ):
        workflow_yml = Path(workflow_path).read_text(encoding="utf-8")
        errors.extend(
            artifact_gate_wiring_errors(
                workflow_path,
                extract_job_body(workflow_yml, "gate"),
                required,
                step_markers,
            )
        )
    return errors


def artifact_gate_wiring_self_test() -> list[str]:
    """Each emitted-artifact gate rejects a dropped id and a dropped download."""

    failures: list[str] = []
    for workflow_path, (required, step_markers) in sorted(
        ARTIFACT_GATE_CONTRACTS.items()
    ):
        gate_body = extract_job_body(
            Path(workflow_path).read_text(encoding="utf-8"), "gate"
        )
        dropped_id = sorted(required)[0]
        for label, mutated in (
            ("a dropped release-contract id", gate_body.replace(
                f"--require {dropped_id}", "", 1
            )),
            ("a dropped artifact download", gate_body.replace(
                "actions/download-artifact@", "actions/download-artifacts@", 1
            )),
        ):
            if mutated == gate_body:
                failures.append(
                    f"artifact gate self-test fixture for {workflow_path} "
                    f"({label}) did not alter the gate"
                )
            elif not artifact_gate_wiring_errors(
                workflow_path, mutated, required, step_markers
            ):
                failures.append(
                    f"{workflow_path} artifact gate accepted {label}"
                )
    return failures


def artifact_gate_wiring_errors(
    workflow_path: str,
    gate_body: str,
    required_contract_ids: set[str],
    step_markers: tuple[str, ...],
) -> list[str]:
    """Wiring errors for one workflow's emitted-artifact `gate` job."""

    errors: list[str] = []

    if ARTIFACT_GATE_DOWNLOAD_ACTION.search(gate_body) is None:
        errors.append(
            f"{workflow_path} jobs.gate must download the published live "
            "artifact with a full-commit-pinned `actions/download-artifact`"
        )

    # The gate must stay free of any build/toolchain step so the trusted build
    # policy keeps reading it as a non-build job.
    for forbidden in ("cargo ", "setup-rust", "rustup", "docker build", "kind "):
        if forbidden in gate_body:
            errors.append(
                f"{workflow_path} jobs.gate must not run `{forbidden.strip()}`; "
                "the aggregate gate carries no build or toolchain surface"
            )

    validator = Path(".github/scripts/validate_live_assertions.py")
    if not validator.is_file():
        errors.append(f"{validator} must exist; it is the emitted-artifact gate")

    required_ids = extract_required_assertion_ids(gate_body)
    if required_ids != required_contract_ids:
        missing = sorted(required_contract_ids - required_ids)
        unexpected = sorted(required_ids - required_contract_ids)
        errors.append(
            f"{workflow_path} jobs.gate must require exactly the "
            f"release-contract assertion ids (missing: {missing}, "
            f"unexpected: {unexpected})"
        )

    # Every artifact step must be reached only through the positively
    # established relevant-and-successful path, so an irrelevant pull request
    # never tries to download an artifact that was never produced.
    for step_marker in step_markers:
        index = gate_body.find(step_marker)
        if index < 0:
            errors.append(
                f"{workflow_path} jobs.gate is missing step `{step_marker}`"
            )
            continue
        following = gate_body[index : index + 400]
        if "if: steps.summarize.outputs.validate == 'true'" not in following:
            errors.append(
                f"{workflow_path} jobs.gate step `{step_marker}` must be "
                "gated on the summarize step's `validate` output"
            )

    return errors


# Checked-in files a job reads from the checkout: scripts, configs, manifests,
# lockfiles and sources under `.github/scripts/` and `tests/`. Paths under
# `target/` (build outputs) and `ci_results/` (files the job writes) are
# produced by the run itself and are not inputs.
_WORKFLOW_INPUT_PATH_RE = re.compile(
    r"(?:\.github/scripts|tests)/[A-Za-z0-9._/-]+"
    r"\.(?:ya?ml|json|py|sh|toml|lock|rs)\b"
)
_WORKFLOW_GENERATED_PATH_PARTS = ("/target/", "/ci_results/")
# `[cd <dir> &&] cargo <build|bench|run|test> <args>` on one shell line.
_CARGO_INVOCATION_RE = re.compile(
    r"(?:\bcd\s+(?P<dir>[A-Za-z0-9._/-]+)\s*&&\s*)?"
    r"\bcargo\s+(?:build|bench|run|test)\b(?P<args>[^\n;&|]*)"
)
_CARGO_TARGET_FLAGS = {"--bin": "bin", "--bench": "bench"}
PERFORMANCE_GATEWAY_FIXTURE_TEST = (
    "tests/unit/config/performance_regression_gateway_config_tests.rs"
)
_FILE_CONFIG_PATH_RE = re.compile(r'FERRUM_FILE_CONFIG_PATH="\$\(pwd\)/([^"]+)"')


def _is_workflow_input(relative: str) -> bool:
    return not any(part in relative for part in _WORKFLOW_GENERATED_PATH_PARTS)


def _named_inputs(text: str) -> set[str]:
    return {
        relative
        for relative in _WORKFLOW_INPUT_PATH_RE.findall(text)
        if _is_workflow_input(relative)
    }


def _cargo_target_inputs(text: str, root: Path) -> set[str]:
    """Manifests, lockfiles and target sources the cargo calls in `text` need.

    A cargo call reads its manifest, the committed `Cargo.lock` beside it and
    the source file of every `--bin` / `--bench` target it names, and the
    command line never has to spell any of them out:
    `cd tests/performance && cargo build --release --bin backend_server`.
    The target source comes from the manifest's `[[bin]]` / `[[bench]]` table
    or from Cargo's default layout. A manifest path built from a shell
    variable names a copy the script makes at run time, not a checkout file,
    so it is skipped.
    """

    inputs: set[str] = set()
    for match in _CARGO_INVOCATION_RE.finditer(text):
        raw_args = match.group("args")
        try:
            args = shlex.split(raw_args)
        except ValueError:
            args = raw_args.split()
        manifest: str | None = None
        targets: list[tuple[str, str]] = []
        index = 0
        while index < len(args):
            arg = args[index]
            value = args[index + 1] if index + 1 < len(args) else None
            if arg == "--manifest-path" and value is not None:
                manifest = value
                index += 2
                continue
            if arg.startswith("--manifest-path="):
                manifest = arg.split("=", 1)[1]
            elif (
                arg in _CARGO_TARGET_FLAGS
                and value is not None
                and not value.startswith("-")
            ):
                targets.append((_CARGO_TARGET_FLAGS[arg], value))
                index += 2
                continue
            index += 1
        if manifest is None:
            directory = match.group("dir")
            manifest = f"{directory}/Cargo.toml" if directory else "Cargo.toml"
        if "$" in manifest:
            continue
        manifest = manifest.removeprefix("./")
        base = PurePosixPath(manifest).parent
        inputs.add(manifest)
        inputs.add((base / "Cargo.lock").as_posix())
        try:
            data = tomllib.loads((root / manifest).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            # A missing manifest is already reported; cargo itself rejects a
            # malformed one.
            continue
        package = data.get("package", {}).get("name")
        for kind, name in targets:
            declared = next(
                (
                    entry.get("path")
                    for entry in data.get(kind, [])
                    if isinstance(entry, dict) and entry.get("name") == name
                ),
                None,
            )
            if declared is None:
                if kind == "bin":
                    declared = "src/main.rs" if name == package else f"src/bin/{name}.rs"
                else:
                    declared = f"benches/{name}.rs"
            inputs.add((base / declared).as_posix())
    return inputs


def _python_import_inputs(script: str, root: Path) -> set[str]:
    """Sibling modules a checked-in Python script imports.

    The scripts the performance job runs import only the standard library and
    modules from their own directory. Any other top-level import must resolve
    to a sibling `<name>.py` or `<name>/__init__.py`, so deleting one fails
    here instead of as an `ImportError` in the scheduled run.
    """

    try:
        tree = ast.parse((root / script).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, SyntaxError):
        return set()
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    base = PurePosixPath(script).parent
    inputs: set[str] = set()
    for name in names:
        if name in sys.stdlib_module_names:
            continue
        package_init = base / name / "__init__.py"
        if (root / package_init).is_file():
            inputs.add(package_init.as_posix())
        else:
            inputs.add((base / f"{name}.py").as_posix())
    return inputs


def workflow_inputs(job_body: str, root: Path) -> set[str]:
    """Every checked-in file a job reads, directly or one step removed.

    - Paths the job body names.
    - Paths named by the shell scripts the job runs (one hop).
    - Each cargo call's manifest, lockfile and `--bin` / `--bench` source,
      both in the job body and in those shell scripts.
    - The sibling modules every collected Python script imports.

    Files the Python verifiers locate from their own repository-root
    constants are not listed here. `main()` runs those verifiers' contract
    checks against the checkout instead.
    """

    inputs = _named_inputs(job_body)
    texts = [job_body]
    for script in sorted(relative for relative in inputs if relative.endswith(".sh")):
        try:
            text = (root / script).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        texts.append(text)
        inputs.update(_named_inputs(text))
    for text in texts:
        inputs.update(_cargo_target_inputs(text, root))
    for script in sorted(relative for relative in inputs if relative.endswith(".py")):
        inputs.update(_python_import_inputs(script, root))
    return inputs


def missing_workflow_inputs(job_body: str, root: Path) -> list[str]:
    """Return the checked-in files a job reads that do not exist.

    `performance-regression.yml` runs only on its schedule and on manual
    dispatch, never on a pull request. A pull request that deletes a file the
    job reads therefore goes green, and the next scheduled run fails instead.
    #7300 deleted `tests/performance/perf_config.yaml` as dead while the job's
    "Start gateway" step still loaded it. Every scheduled run from 2026-11-12
    then failed with `Configuration file not found`. Checking here moves that
    failure onto the pull request that removes the file, including inputs the
    job reaches only through a manifest, a script or an import
    (`workflow_inputs`).

    This checks existence only. Whether the gateway config still loads is
    covered by `PERFORMANCE_GATEWAY_FIXTURE_TEST`.
    """

    return sorted(
        relative
        for relative in workflow_inputs(job_body, root)
        if not (root / relative).is_file()
    )


def performance_gateway_fixture_errors(job_body: str, test_source: str) -> list[str]:
    """The gateway config the job starts from is the one the Rust test loads."""

    paths = _FILE_CONFIG_PATH_RE.findall(job_body)
    if len(paths) != 1:
        return [
            "jobs.performance-regression must start its gateway from exactly one "
            'FERRUM_FILE_CONFIG_PATH="$(pwd)/<checked-in file>"'
        ]
    if f'"/{paths[0]}"' not in test_source:
        return [
            f"jobs.performance-regression starts its gateway from {paths[0]}, but "
            f"{PERFORMANCE_GATEWAY_FIXTURE_TEST} does not load that file through "
            "the file loader; point the test at the file the workflow uses"
        ]
    return []


def missing_workflow_inputs_self_test() -> list[str]:
    """Each input class is required, and generated paths are ignored."""

    import tempfile

    failures: list[str] = []
    job_body = textwrap.dedent(
        """\
        steps:
          - run: python3 .github/scripts/verify_contract.py --self-test
          - run: cargo bench --manifest-path tests/performance/mesh/Cargo.toml --bench rr_selection
          - run: bash .github/scripts/run_compare.sh
          - run: |
              cargo build --profile ci-release --bin ferrum-edge
              cd tests/performance && cargo build --release --bin backend_server
          - run: |
              FERRUM_FILE_CONFIG_PATH="$(pwd)/tests/fixtures/gateway.yaml" \\
              ./target/ci-release/ferrum-edge run
          - run: |
              python3 tests/performance/ci_overhead_bench.py \\
                --output tests/performance/ci_results/overhead_results.json
              ls tests/performance/mesh/target/criterion/fixture.json
        """
    )
    tree = {
        "Cargo.toml": (
            '[package]\nname = "ferrum-edge"\n\n'
            '[[bin]]\nname = "ferrum-edge"\npath = "src/main.rs"\n'
        ),
        "Cargo.lock": "",
        "src/main.rs": "",
        "tests/performance/Cargo.toml": (
            '[package]\nname = "backend_server"\n\n'
            '[[bin]]\nname = "backend_server"\npath = "backend_server.rs"\n'
        ),
        "tests/performance/Cargo.lock": "",
        "tests/performance/backend_server.rs": "",
        "tests/performance/ci_overhead_bench.py": "import json\n",
        "tests/performance/mesh/Cargo.toml": (
            '[package]\nname = "mesh"\n\n'
            '[[bench]]\nname = "rr_selection"\nharness = false\n'
        ),
        "tests/performance/mesh/Cargo.lock": "",
        "tests/performance/mesh/benches/rr_selection.rs": "",
        "tests/fixtures/gateway.yaml": "",
        ".github/scripts/verify_contract.py": "import sys\nfrom pathlib import Path\n",
        ".github/scripts/run_compare.sh": (
            "python3 .github/scripts/compare_helper.py\n"
            'cargo bench --manifest-path "$SRC/tests/performance/mesh/Cargo.toml" '
            "--bench rr_selection --no-run\n"
        ),
        ".github/scripts/compare_helper.py": "import json\nfrom compare_lib import load\n",
        ".github/scripts/compare_lib.py": "",
    }
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for relative, content in tree.items():
            (root / relative).parent.mkdir(parents=True, exist_ok=True)
            (root / relative).write_text(content, encoding="utf-8")
        missing = missing_workflow_inputs(job_body, root)
        if missing:
            failures.append(
                "workflow input self-test reported inputs that exist or are "
                f"generated by the job: {missing}"
            )
        expected_inputs = set(tree)
        found = workflow_inputs(job_body, root)
        if found != expected_inputs:
            failures.append(
                "workflow input self-test collected the wrong input set "
                f"(missing: {sorted(expected_inputs - found)}, "
                f"unexpected: {sorted(found - expected_inputs)})"
            )
        # Deleting any one input, whether named or reached through a
        # manifest, a script or an import, is reported, and nothing else is.
        for relative in sorted(tree):
            path = root / relative
            content = path.read_text(encoding="utf-8")
            path.unlink()
            missing = missing_workflow_inputs(job_body, root)
            path.write_text(content, encoding="utf-8")
            if missing != [relative]:
                failures.append(
                    f"workflow input self-test expected exactly {relative} to be "
                    f"reported once deleted, got {missing}"
                )

    test_source = (
        'const CONFIG: &str = concat!(env!("CARGO_MANIFEST_DIR"), '
        '"/tests/fixtures/gateway.yaml");\n'
    )
    if performance_gateway_fixture_errors(job_body, test_source):
        failures.append(
            "gateway fixture parity self-test rejected a test that loads the "
            "workflow's config"
        )
    if not performance_gateway_fixture_errors(
        job_body, test_source.replace("gateway.yaml", "other.yaml")
    ):
        failures.append(
            "gateway fixture parity self-test accepted a test that loads a "
            "different file than the workflow"
        )
    return failures


PKCS11_JOB = "test-pkcs11-softhsm"
PKCS11_PRECOMPILE_STEP = "Precompile PKCS#11 signer and pairing test binaries"
PKCS11_SIGNER_STEP = "Run PKCS#11 signer smoke test"
PKCS11_PAIRING_STEP = "Run PKCS#11 certificate-pairing tests"
# Both PKCS#11 libtest binaries are built before either filter runs, one Cargo
# invocation each. In a single invocation the library test harness and the
# plain library that unit_tests links compile side by side, and that pair of
# whole-crate rustc runs has exhausted the hosted runner. The step's executable
# lines (comments and blank lines aside) are pinned exactly, so an appended
# target, a commented or echoed build, or a suppressed failure is rejected.
PKCS11_PRECOMPILE_LINES = (
    f"- name: {PKCS11_PRECOMPILE_STEP}",
    "run: |",
    "set -euo pipefail",
    "cargo test --features pkcs11 --lib --no-run",
    "cargo test --features pkcs11 --test unit_tests --no-run",
    "env:",
    "RUST_BACKTRACE: 1",
)
_WORKFLOW_STEP_BOUNDARY_RE = re.compile(r"(?m)^(?=      - )")


def _executable_step_lines(step: str) -> list[str]:
    return [
        line.strip()
        for line in step.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def pkcs11_precompile_errors(ci_yml: str) -> list[str]:
    """Require the PKCS#11 binaries to be built, separately, before any filter."""

    try:
        steps = _WORKFLOW_STEP_BOUNDARY_RE.split(extract_job_body(ci_yml, PKCS11_JOB))
    except RuntimeError as error:
        return [str(error)]
    positions: dict[str, list[int]] = {}
    for index, step in enumerate(steps):
        for name in (PKCS11_PRECOMPILE_STEP, PKCS11_SIGNER_STEP, PKCS11_PAIRING_STEP):
            if step.startswith(f"      - name: {name}\n"):
                positions.setdefault(name, []).append(index)
    precompile = positions.get(PKCS11_PRECOMPILE_STEP, [])
    signer = positions.get(PKCS11_SIGNER_STEP, [])
    pairing = positions.get(PKCS11_PAIRING_STEP, [])
    if not (
        len(precompile) == len(signer) == len(pairing) == 1
        and precompile[0] < signer[0] < pairing[0]
        and _executable_step_lines(steps[precompile[0]]) == list(PKCS11_PRECOMPILE_LINES)
    ):
        return [
            f"jobs.{PKCS11_JOB} must precompile the pkcs11 lib harness and the "
            "unit_tests binary, one Cargo invocation each under "
            "`set -euo pipefail`, before running either filter"
        ]
    return []


def pkcs11_precompile_self_test(ci_yml: str) -> list[str]:
    """Mutations of the real workflow that must fail the PKCS#11 contract."""

    failures: list[str] = []
    if pkcs11_precompile_errors(ci_yml):
        return failures  # The repository check itself reports the failure.
    lib_build = "          cargo test --features pkcs11 --lib --no-run\n"
    unit_build = "          cargo test --features pkcs11 --test unit_tests --no-run\n"
    body = extract_job_body(ci_yml, PKCS11_JOB)
    steps = _WORKFLOW_STEP_BOUNDARY_RE.split(body)
    precompile = next(
        step for step in steps
        if step.startswith(f"      - name: {PKCS11_PRECOMPILE_STEP}\n")
    )
    signer = next(
        step for step in steps
        if step.startswith(f"      - name: {PKCS11_SIGNER_STEP}\n")
    )
    reordered_body = body.replace(precompile, "", 1).replace(signer, signer + precompile, 1)
    mutations = {
        "combined invocation": (
            lib_build + unit_build,
            "          cargo test --features pkcs11 --lib --test unit_tests --no-run\n",
        ),
        "appended unit_tests target": (
            lib_build,
            "          cargo test --features pkcs11 --lib --no-run --test unit_tests\n",
        ),
        "commented lib build": (lib_build, "          # cargo test --features pkcs11 --lib --no-run\n"),
        "echoed unit build": (unit_build, "          echo cargo test --features pkcs11 --test unit_tests --no-run\n"),
        "suppressed failure": (unit_build, unit_build.rstrip("\n") + " || true\n"),
        "missing pipefail": ("          set -euo pipefail\n          cargo test --features pkcs11 --lib", "          cargo test --features pkcs11 --lib"),
        "disabled step": (
            f"      - name: {PKCS11_PRECOMPILE_STEP}\n",
            f"      - name: {PKCS11_PRECOMPILE_STEP}\n        if: false\n",
        ),
        "precompile after signer": (body, reordered_body),
    }
    for label, (before, after) in mutations.items():
        if before not in ci_yml:
            failures.append(f"PKCS#11 precompile self-test fixture is stale: {label}")
            continue
        if not pkcs11_precompile_errors(ci_yml.replace(before, after, 1)):
            failures.append(f"PKCS#11 precompile contract accepted mutation: {label}")
    return failures


def main() -> int:
    ci_path = Path(".github/workflows/ci.yml")
    ci_yml = ci_path.read_text(encoding="utf-8")
    needs = extract_test_needs(ci_yml)
    missing = sorted(REQUIRED_JOBS - needs)
    extra = sorted(needs - REQUIRED_JOBS)

    planner_errors: list[str] = []
    aggregate_body = extract_job_body(ci_yml, "test")
    unit_body = extract_job_body(ci_yml, "test-unit")
    unit_precompile = "Precompile inline and hardening test binaries"
    unit_inline = "Run inline lib tests"
    unit_hardening = "Run cache accounting and reload safety regressions"
    if not (
        unit_body.count("cargo test $UNIT_PRECOMPILE_TARGETS --no-run") == 1
        and unit_body.count('precompile: "--lib"') == 1
        and unit_body.count('precompile: "--test unit_tests"') == 1
        and 0 <= unit_body.find(unit_precompile)
        < unit_body.find(unit_inline)
        < unit_body.find(unit_hardening)
    ):
        planner_errors.append(
            "jobs.test-unit must precompile each shard's targets (the inline lib "
            "harness on its own shard) before running inline or plugin-hardening tests"
        )

    # Optional ACME coverage must use the small DNS target and prove every
    # required selection. The self-tests exercise missing/ignored tests and
    # disabled, masked, or retargeted literal workflow commands, plus Cargo/tee
    # pipeline failure propagation and read-only report validation (issue #4669).
    planner_errors.extend(unit_ci_contract_errors())
    planner_errors.extend(unit_ci_self_test())

    planner_errors.extend(pkcs11_precompile_errors(ci_yml))
    planner_errors.extend(pkcs11_precompile_self_test(ci_yml))

    for job in sorted(REQUIRED_JOBS):
        if f"needs.{job}.result" not in aggregate_body:
            planner_errors.append(
                f"jobs.test must report and enforce the result of `{job}`"
            )

    for job in sorted(REMOVED_MIRROR_JOBS):
        if re.search(rf"(?m)^  {re.escape(job)}:$", ci_yml):
            planner_errors.append(f"jobs.{job} must remain removed from ci.yml")
    if "(CI mirror)" in ci_yml:
        planner_errors.append("ci.yml must not contain runner-holding CI mirror jobs")

    for job, output in sorted(PATH_GATED_JOBS.items()):
        body = extract_job_body(ci_yml, job)
        if not job_needs(body, "ci-plan"):
            planner_errors.append(f"jobs.{job} must directly need ci-plan")
        if "needs.ci-plan.outputs.mode == 'full'" not in body:
            planner_errors.append(f"jobs.{job} must require full CI mode")
        if f"needs.ci-plan.outputs.{output} == 'true'" not in body:
            planner_errors.append(
                f"jobs.{job} must use the ci-plan `{output}` path gate"
            )
        if PATH_GATED_EVENT_GUARD not in body:
            planner_errors.append(
                f"jobs.{job} must admit pull_request, merge_group, push to "
                "main, and workflow_dispatch"
            )
        if f"needs.ci-plan.outputs.{output}" not in aggregate_body:
            planner_errors.append(
                f"jobs.test must enforce the ci-plan `{output}` path gate"
            )

    for job in sorted(REMOVED_JOBS):
        if re.search(rf"(?m)^  {re.escape(job)}:$", ci_yml):
            planner_errors.append(f"consolidated jobs.{job} must not remain in ci.yml")

    # Every consumer job that downloads an artifact produced by
    # `build-test-artifacts` must have its gate covered by the matching build,
    # archive, and upload conditions so a selective PR plan never fails on a
    # missing download.
    planner_errors.extend(test_artifact_consumer_wiring_errors(ci_yml))
    planner_errors.extend(test_artifact_consumer_wiring_self_test(ci_yml))

    # `ci-plan` must opt into granular gates via env var (preserving legacy
    # `run_rust` for un-rebased PR workflows) and fail closed to `mode=full`
    # before writing `mode` to GITHUB_OUTPUT when `paths_classifiable != true`.
    plan_body = extract_job_body(ci_yml, "ci-plan")
    planner_errors.extend(check_mode_and_granular_opt_in(plan_body))
    planner_errors.extend(mode_and_granular_opt_in_self_test(plan_body))

    for workflow_path, required_check in DEDICATED_REQUIRED_CHECKS.items():
        workflow_yml = Path(workflow_path).read_text(encoding="utf-8")
        expected_workflow_name = DEDICATED_WORKFLOW_NAMES.get(workflow_path)
        if expected_workflow_name is not None:
            if not workflow_has_exact_name(workflow_yml, expected_workflow_name):
                planner_errors.append(
                    f"{workflow_path} must keep workflow name "
                    f"`{expected_workflow_name}` for the publication inventory"
                )
            if not main_push_trigger_is_unconditional(workflow_yml):
                planner_errors.append(
                    f"{workflow_path} must run on every push to main so each "
                    "main commit carries the release evidence"
                )
        if not pull_request_trigger_is_unconditional(workflow_yml):
            planner_errors.append(
                f"{workflow_path} must trigger on every pull request without path filters"
            )

        job = str(required_check["job"])
        body = extract_job_body(workflow_yml, job)
        expected_name = str(required_check["name"])
        if not re.search(rf"(?m)^    name: {re.escape(expected_name)}$", body):
            planner_errors.append(
                f"{workflow_path} jobs.{job} must keep required check name `{expected_name}`"
            )
        if not _JOB_IF_ALWAYS_RE.search(body):
            planner_errors.append(f"{workflow_path} jobs.{job} must run with if: always()")
        if not _RUNS_ON_UBUNTU_RE.search(body):
            planner_errors.append(
                f"{workflow_path} jobs.{job} must use the dedicated required-check runner"
            )

        expected_needs = set(required_check["needs"])
        actual_needs = extract_job_needs(body)
        if actual_needs != expected_needs:
            planner_errors.append(
                f"{workflow_path} jobs.{job}.needs must be {sorted(expected_needs)}"
            )

        for contract in sorted(required_check["contract"]):
            if contract not in body:
                planner_errors.append(
                    f"{workflow_path} jobs.{job} is missing fail-closed contract `{contract}`"
                )
        if workflow_path == ".github/workflows/mesh-e2e-service-waypoint-live.yml":
            check_service_waypoint_aggregate_gate(workflow_yml, planner_errors)
            for label, mutated in (
                (
                    "quoted workflow defaults",
                    '"defaults":\n  run:\n    shell: bash -c true {0}\n' + workflow_yml,
                ),
                (
                    "disabled gate step",
                    workflow_yml.replace(
                        "      - name: Summarize mesh e2e ServiceWaypoint live result\n",
                        "      - name: Summarize mesh e2e ServiceWaypoint live result\n"
                        "        if: false\n",
                        1,
                    ),
                ),
                (
                    "escaped continue-on-error on gate step",
                    workflow_yml.replace(
                        "      - name: Summarize mesh e2e ServiceWaypoint live result\n",
                        "      - name: Summarize mesh e2e ServiceWaypoint live result\n"
                        '        "\\u0063ontinue-on-error": true\n',
                        1,
                    ),
                ),
                (
                    "missing exit 1 on failed live job",
                    workflow_yml.replace(
                        '            echo "Live datapath validation failed or did not complete: $LIVE_RESULT." >> "$GITHUB_STEP_SUMMARY"\n'
                        "            exit 1\n",
                        '            echo "Live datapath validation failed or did not complete: $LIVE_RESULT." >> "$GITHUB_STEP_SUMMARY"\n',
                        1,
                    ),
                ),
                (
                    "missing exit 1 on absent or unknown L7 state",
                    workflow_yml.replace(
                        '              echo "Live job succeeded without ServiceWaypoint L7 active (l7_state=$L7_STATE); failing closed." >> "$GITHUB_STEP_SUMMARY"\n'
                        "              exit 1\n",
                        '              echo "Live job succeeded without ServiceWaypoint L7 active (l7_state=$L7_STATE); failing closed." >> "$GITHUB_STEP_SUMMARY"\n',
                        1,
                    ),
                ),
                (
                    "hardcoded literal l7_state output in live job",
                    workflow_yml.replace(
                        "      l7_state: ${{ steps.suite.outputs.l7_state }}\n",
                        "      l7_state: present\n",
                        1,
                    ),
                ),
                (
                    "disabled suite producer step",
                    workflow_yml.replace(
                        "      - name: Run live ServiceWaypoint mesh e2e suite\n",
                        "      - name: Run live ServiceWaypoint mesh e2e suite\n"
                        "        if: false\n",
                        1,
                    ),
                ),
                (
                    "no-op suite producer command",
                    workflow_yml.replace(
                        "          tests/k8s/mesh_e2e_service_waypoint/run.sh\n",
                        "          true\n",
                        1,
                    ),
                ),
                (
                    "ref-keyed push concurrency that can cancel pending main runs",
                    workflow_yml.replace(
                        "format('mesh-e2e-service-waypoint-live-push-{0}', github.sha)",
                        "format('mesh-e2e-service-waypoint-live-{0}', github.ref)",
                        1,
                    ),
                ),
                (
                    "comment-decoy push concurrency hiding github.ref in active group",
                    workflow_yml.replace(
                        f"  group: {EXPECTED_SERVICE_WAYPOINT_CONCURRENCY_GROUP}\n",
                        "  # format('mesh-e2e-service-waypoint-live-push-{0}', github.sha)\n"
                        "  group: "
                        + EXPECTED_SERVICE_WAYPOINT_CONCURRENCY_GROUP.replace(
                            "format('mesh-e2e-service-waypoint-live-push-{0}', github.sha)",
                            "format('mesh-e2e-service-waypoint-live-{0}', github.ref)",
                        )
                        + "\n",
                        1,
                    ),
                ),
                (
                    "quoted paths-ignore filter on main push trigger",
                    workflow_yml.replace(
                        "  push:\n    branches:\n      - main\n",
                        '  push:\n    branches:\n      - main\n    "paths-ignore":\n      - "docs/**"\n',
                        1,
                    ),
                ),
            ):
                probe_errors: list[str] = []
                check_service_waypoint_aggregate_gate(mutated, probe_errors)
                if mutated == workflow_yml or not probe_errors:
                    planner_errors.append(
                        f"ServiceWaypoint aggregate gate self-test must reject {label}"
                    )
        if workflow_path == ".github/workflows/fips-build.yml":
            check_fips_aggregate_guards(workflow_yml, planner_errors)
            # Self-test the shared structural FIPS guard verifier against
            # quoted defaults, spaced shell override, and escaped continue-on-error.
            for label, mutated in (
                (
                    "quoted workflow defaults",
                    '"defaults":\n  run:\n    shell: bash -c true {0}\n' + workflow_yml,
                ),
                (
                    "spaced shell key on guard",
                    workflow_yml.replace(
                        "      - name: Fail when FIPS compile did not succeed\n",
                        "      - name: Fail when FIPS compile did not succeed\n        shell : bash -c true {0}\n",
                        1,
                    ),
                ),
                (
                    "escaped continue-on-error on guard",
                    workflow_yml.replace(
                        "      - name: Fail when FIPS compile did not succeed\n",
                        '      - name: Fail when FIPS compile did not succeed\n        "\\u0063ontinue-on-error": true\n',
                        1,
                    ),
                ),
            ):
                probe_errors: list[str] = []
                check_fips_aggregate_guards(mutated, probe_errors)
                if mutated == workflow_yml or not probe_errors:
                    planner_errors.append(
                        f"FIPS aggregate guard self-test must reject {label}"
                    )

    for workflow_path, required_name in sorted(REQUIRED_MERGE_GROUP_WORKFLOWS.items()):
        workflow_yml = Path(workflow_path).read_text(encoding="utf-8")
        if not merge_group_trigger_is_present(workflow_yml):
            planner_errors.append(
                f"{workflow_path} must declare an unconditional merge_group "
                "trigger so the merge queue can report required check "
                f"`{required_name}`"
            )
        # Exact check-name parity on PR and merge-group runs: the job `name:`
        # is the GitHub Actions check context for both events.
        if not re.search(
            rf"(?m)^    name: {re.escape(required_name)}$",
            workflow_yml,
        ):
            planner_errors.append(
                f"{workflow_path} must keep required check name `{required_name}`"
            )
        for marker in MERGE_GROUP_SHA_CONTRACT_MARKERS:
            if marker not in workflow_yml:
                planner_errors.append(
                    f"{workflow_path} must be event-aware for merge_group SHA/base "
                    f"selection (missing `{marker}`)"
                )
        for marker in MERGE_GROUP_CONCURRENCY_MARKERS:
            if marker not in workflow_yml:
                planner_errors.append(
                    f"{workflow_path} concurrency must distinguish merge_group "
                    f"runs (missing `{marker}`)"
                )
        # A merge queue only admits a pull request whose required checks have
        # already passed on the pull request itself, so a `paths:` filter that
        # keeps a required owner from reporting on the PR event would strand
        # the queue entry precondition, including for the merge-group-only
        # trusted boundary, whose PR-side run is what keeps a candidate from
        # rewriting its own gate before the queue executes it.
        if not pull_request_trigger_is_unconditional(workflow_yml):
            planner_errors.append(
                f"{workflow_path} must trigger on every pull request "
                "(pull_request or pull_request_target) without path filters"
            )
        # Fail closed: never trust absent pull_request fields as a silent
        # main-only / no-op path for required merge-group validation.
        if workflow_path == ".github/workflows/cross-build-policy.yml":
            if "pull_request_target:" not in workflow_yml:
                planner_errors.append(
                    f"{workflow_path} must preserve pull_request_target for fork-safe PR checks"
                )
            if "persist-credentials: false" not in workflow_yml:
                planner_errors.append(
                    f"{workflow_path} must keep persist-credentials disabled"
                )
            if _CONTENTS_WRITE_RE.search(workflow_yml):
                planner_errors.append(
                    f"{workflow_path} must not grant contents: write"
                )
        if workflow_path == ".github/workflows/ci.yml":
            if "github.event_name == 'merge_group'" not in workflow_yml:
                planner_errors.append(
                    "ci.yml job gates must include merge_group alongside pull_request"
                )
            if '"$EVENT_NAME" = "merge_group"' not in workflow_yml:
                planner_errors.append(
                    "ci.yml planner must handle merge_group base/head selection"
                )

    # Both production gates require every repository-required product check
    # for the exact release commit. Ordinary main validation publishes nothing
    # and must not poll release prerequisites in a conformance workflow.
    planner_errors.extend(
        f"publication gate self-test: {failure}"
        for failure in publication_gate_self_test()
    )
    try:
        publication_inventory = load_publication_inventory()
    except (OSError, PublicationContractError) as error:
        planner_errors.append(f"publication inventory failed closed: {error}")
    else:
        planner_errors.extend(
            publication_gate_contract_errors(dict(REQUIRED_MERGE_GROUP_WORKFLOWS))
        )
        # Adversarial fixture: a context that branch protection newly requires
        # but that nothing publishes against must fail this policy run.
        fabricated = dict(REQUIRED_MERGE_GROUP_WORKFLOWS)
        fabricated[".github/workflows/fabricated-required.yml"] = (
            "Fabricated Required Check"
        )
        if not publication_context_parity_errors(fabricated, publication_inventory):
            planner_errors.append(
                "a newly required check with no publication-inventory entry "
                "must fail the publication contract"
            )

    planner_errors.extend(ci_policy_parallel_self_test())
    planner_errors.extend(release_dispatch_self_test())
    planner_errors.extend(latest_trusted_scheduled_runs_self_test())
    planner_errors.extend(smoke_sqlite_volume_self_test())
    planner_errors.extend(merge_group_self_test())
    planner_errors.extend(optional_live_suite_self_test())

    # Optional live suites (issue #3908): trusted-base relevance, an
    # always-reporting aggregate, and NO branch-protection requirement.
    required_check_names = set(REQUIRED_MERGE_GROUP_WORKFLOWS.values()) | {
        required_check["name"] for required_check in DEDICATED_REQUIRED_CHECKS.values()
    }
    for workflow_path, contract in sorted(OPTIONAL_LIVE_SUITE_WORKFLOWS.items()):
        workflow_yml = Path(workflow_path).read_text(encoding="utf-8")
        aggregate_name = contract["name"]
        if workflow_path in REQUIRED_MERGE_GROUP_WORKFLOWS:
            planner_errors.append(
                f"{workflow_path} must stay out of REQUIRED_MERGE_GROUP_WORKFLOWS; "
                "promoting an optional live suite to a required check is a "
                "separate, deliberate branch-protection change"
            )
        if workflow_path in DEDICATED_REQUIRED_CHECKS:
            planner_errors.append(
                f"{workflow_path} must stay out of DEDICATED_REQUIRED_CHECKS"
            )
        if aggregate_name in required_check_names:
            planner_errors.append(
                f"{workflow_path} aggregate `{aggregate_name}` must not collide "
                "with a branch-protection-required check name"
            )
        planner_errors.extend(
            check_optional_live_suite_aggregate(workflow_yml, workflow_path, contract)
        )
        planner_errors.extend(
            optional_live_suite_trigger_errors(workflow_yml, workflow_path)
        )
        for marker in MERGE_GROUP_SHA_CONTRACT_MARKERS:
            if marker not in workflow_yml:
                planner_errors.append(
                    f"{workflow_path} must be event-aware for merge_group "
                    f"SHA/base selection (missing `{marker}`)"
                )
        for marker in MERGE_GROUP_CONCURRENCY_MARKERS:
            if marker not in workflow_yml:
                planner_errors.append(
                    f"{workflow_path} concurrency must distinguish merge_group "
                    f"runs (missing `{marker}`)"
                )

    ci_plan_body = extract_job_body(ci_yml, "ci-plan")
    pr_nul_diff = (
        'git diff --name-only --no-renames -z "${base_ref}...HEAD" > "$changed_files"'
    )
    merge_nul_diff = (
        'git diff --name-only --no-renames -z '
        '"${MERGE_BASE_SHA}...HEAD" > "$changed_files"'
    )
    if pr_nul_diff not in ci_plan_body:
        planner_errors.append(
            "jobs.ci-plan must collect pull_request changed files with "
            "`git diff --name-only --no-renames -z`"
        )
    if merge_nul_diff not in ci_plan_body:
        planner_errors.append(
            "jobs.ci-plan must collect merge_group changed files with "
            "`git diff --name-only --no-renames -z`"
        )
    if ci_plan_body.count("--name-only --no-renames -z") != 2:
        planner_errors.append(
            "jobs.ci-plan must NUL-delimit both pull_request and merge_group "
            "changed-file diffs"
        )
    if "| sort > \"$changed_files\"" in ci_plan_body:
        planner_errors.append(
            "jobs.ci-plan must not pipe changed files through newline sort"
        )
    planner_errors.extend(classifiable_handshake_self_test(ci_plan_body))
    if 's/^paths_classifiable=//p' not in ci_plan_body:
        planner_errors.append(
            "jobs.ci-plan must parse paths_classifiable from the planner plan"
        )
    if '[ "$paths_classifiable" = "true" ]' not in ci_plan_body:
        planner_errors.append(
            "jobs.ci-plan must list changed files only when the planner "
            "marks the NUL stream classifiable"
        )
    classifiable_at = ci_plan_body.find('[ "$paths_classifiable" = "true" ]')
    reason_at = ci_plan_body.find('echo "$reason"')
    if classifiable_at == -1 or reason_at == -1 or classifiable_at > reason_at:
        planner_errors.append(
            "jobs.ci-plan must echo the planner reason only after proving "
            "the changed-file stream is classifiable"
        )
    if "while IFS= read -r -d '' path; do" not in ci_plan_body:
        planner_errors.append(
            "jobs.ci-plan must consume classifiable changed files as a NUL stream"
        )
    if "while IFS= read -r path; do" in ci_plan_body:
        planner_errors.append(
            "jobs.ci-plan must not parse changed files as newline-delimited"
        )
    if UNCLASSIFIABLE_REASON not in ci_plan_body:
        planner_errors.append(
            "jobs.ci-plan must summarize unclassifiable paths with the "
            "planner canned reason and must not interpolate hostile bytes"
        )
    planner_src = Path(".github/scripts/pr_ci_plan.py").read_text(encoding="utf-8")
    for marker, detail in (
        (
            "def parse_nul_changed_files(",
            "jobs.ci-plan planner must parse changed files as a NUL stream",
        ),
        (
            'if not data.endswith(b"\\0"):',
            "jobs.ci-plan planner must require a complete NUL-terminated stream",
        ),
        (
            'r"^[A-Za-z0-9._+@~ /-]{1,4096}$"',
            "jobs.ci-plan planner must keep the conservative path allowlist",
        ),
        (
            'print(f"paths_classifiable={str(paths_classifiable).lower()}")',
            "jobs.ci-plan planner must emit paths_classifiable before interpolating paths",
        ),
    ):
        if marker not in planner_src:
            planner_errors.append(detail)
    classifiable_emit = planner_src.find(
        'print(f"paths_classifiable={str(paths_classifiable).lower()}")'
    )
    reason_emit = planner_src.find('print(f"reason={reason}")')
    if classifiable_emit == -1 or reason_emit == -1 or classifiable_emit > reason_emit:
        planner_errors.append(
            "jobs.ci-plan planner must emit paths_classifiable before reason"
        )

    coverage_plan_body = extract_job_body(
        Path(".github/workflows/coverage.yml").read_text(encoding="utf-8"),
        "coverage-plan",
    )
    if (
        'git diff --name-only --no-renames "${base_ref}...HEAD" > "$changed_files"'
        not in coverage_plan_body
    ):
        planner_errors.append(
            "jobs.coverage-plan must disable rename detection when collecting "
            "pull_request changed files"
        )
    if (
        'git diff --name-only --no-renames "${MERGE_BASE_SHA}...HEAD" > "$changed_files"'
        not in coverage_plan_body
    ):
        planner_errors.append(
            "jobs.coverage-plan must diff merge_group commits with rename "
            "detection disabled"
        )

    gateway_changes_body = extract_job_body(
        Path(".github/workflows/gateway-api-conformance.yml").read_text(
            encoding="utf-8"
        ),
        "changes",
    )
    if (
        'git diff --name-only --no-renames "${trusted_sha}...HEAD" \\\n'
        '              | sort > "$changed_files"'
        not in gateway_changes_body
    ):
        planner_errors.append(
            "jobs.changes in gateway-api-conformance.yml must diff against the "
            "pinned trusted base with rename detection disabled"
        )
    # GHSA-c57q-j5hg-w4vc: relevance for this required gate comes from the
    # trusted-base filter blob (verify_cross_build_policy.py freezes the job
    # as LIVE_SUITE_RELEVANCE_JOB_TEMPLATE); the checkout's copy never runs.
    if (
        'git cat-file blob "$entry_object" > "$trusted_filter"'
        not in gateway_changes_body
        or "filter_args=(--suite gateway-api " not in gateway_changes_body
        or "python3 .github/scripts/live_suite_path_filter.py" in gateway_changes_body
    ):
        planner_errors.append(
            "jobs.changes in gateway-api-conformance.yml must run the trusted-base "
            "live_suite_path_filter.py for --suite gateway-api, never the "
            "pull request's own copy"
        )

    # The performance regression check runs out of band (twice-weekly schedule and
    # manual dispatch) in its own workflow; its static-contract steps stay pinned.
    performance_regression_yml = Path(
        ".github/workflows/performance-regression.yml"
    ).read_text(encoding="utf-8")
    performance_regression_body = extract_job_body(
        performance_regression_yml, "performance-regression"
    )
    if "verify_mesh_performance_baselines_workflow.py" not in performance_regression_body:
        planner_errors.append(
            "jobs.performance-regression must invoke "
            "verify_mesh_performance_baselines_workflow.py"
        )
    if (
        "python3 .github/scripts/verify_mesh_performance_baselines_workflow.py --self-test"
        not in performance_regression_body
    ):
        planner_errors.append(
            "jobs.performance-regression must self-test the mesh baselines "
            "workflow verifier"
        )
    if not re.search(
        r"(?m)^\s*python3 \.github/scripts/"
        r"verify_mesh_performance_baselines_workflow\.py\s*$",
        performance_regression_body,
    ):
        planner_errors.append(
            "jobs.performance-regression must run the mesh baselines workflow verifier"
        )
    static_idx = performance_regression_body.find(
        "Verify mesh performance baselines workflow contract"
    )
    benchmark_setup_idx = performance_regression_body.find(
        "uses: ./.github/actions/setup-rust-ci"
    )
    if static_idx == -1 or benchmark_setup_idx == -1 or static_idx > benchmark_setup_idx:
        planner_errors.append(
            "jobs.performance-regression must run mesh baseline workflow "
            "contracts after checkout and before the benchmark toolchain setup"
        )
    # The job never runs on a pull request, so a deleted input would otherwise
    # surface only as a red scheduled run on `main`.
    planner_errors.extend(missing_workflow_inputs_self_test())
    for relative in missing_workflow_inputs(performance_regression_body, Path(".")):
        planner_errors.append(
            "jobs.performance-regression reads "
            f"{relative}, which does not exist in the checkout; restore it or "
            "change the workflow in the same pull request"
        )
    fixture_test = Path(PERFORMANCE_GATEWAY_FIXTURE_TEST)
    planner_errors.extend(
        performance_gateway_fixture_errors(
            performance_regression_body,
            fixture_test.read_text(encoding="utf-8") if fixture_test.is_file() else "",
        )
    )
    # The job's static protocol-perf step runs this verifier, which reads its
    # inputs (budgets, runbook, harness, configs) from repository-root
    # constants that `workflow_inputs` cannot see. Run the same contract here
    # so a pull request that breaks it fails before the scheduled run does.
    # The mesh baselines verifier, the other such step, is run further down.
    if protocol_perf_workflow_self_test() != 0:
        planner_errors.append("protocol-perf-regression workflow verifier self-test failed")
    protocol_perf_errors: list[str] = []
    protocol_perf_repository_contract(protocol_perf_errors)
    planner_errors.extend(
        f"protocol-perf-regression workflow contract: {error}"
        for error in protocol_perf_errors
    )

    for output in sorted(set(PATH_GATED_JOBS.values())):
        if not re.search(rf"(?m)^      {re.escape(output)}:", ci_plan_body):
            planner_errors.append(f"jobs.ci-plan must publish `{output}`")
    if "cargo fmt --all -- --check" not in ci_plan_body:
        planner_errors.append("jobs.ci-plan must run the Rust formatting gate")
    if "integration-coverage.diff" not in ci_plan_body:
        planner_errors.append(
            "jobs.ci-plan must run the integration shard-coverage gate"
        )
    # Issue #3615: the node-agent/ambient chart runtime lint must run the checker
    # extracted from the trusted base, so a pull request cannot replace its own
    # gate. It lives in the `helm-chart` job, NOT in `ci-plan`: the trusted ARM64
    # Cross build policy freezes the per-job digest of every Cross-sensitive
    # `ci.yml` job and `ci-plan` is one of them, while `helm-chart` carries no
    # Cross executable, configuration, ARM64 target, or opaque inline shell and
    # so contributes no surface to that contract.
    #
    # `helm-chart` rather than a new standalone job because it is already an
    # enforced gate: it is a `needs` of the required `test` aggregate and is
    # asserted there by `require_planned_gate "Helm chart"`. That makes the lint
    # blocking today with no branch-protection change and without touching the
    # aggregate wiring, which the same policy compares byte for byte. Its
    # `run_helm` path gate fires on `^charts/`, a strict superset of the
    # `charts/**` tree the checker scans, so a pull request that skips the job
    # cannot contain a violation for it to find.
    if "check_node_agent_chart_runtime.py" in ci_plan_body:
        planner_errors.append(
            "jobs.ci-plan must not carry the chart runtime lint; the trusted "
            "Cross build policy freezes its per-job digest"
        )
    chart_runtime_lint_body = extract_job_body(ci_yml, "helm-chart")
    if "fetch-depth: 0" not in chart_runtime_lint_body:
        planner_errors.append(
            "jobs.helm-chart must check out full history so the trusted "
            "base chart runtime checker is reachable"
        )
    # The chart runtime lint renders with the Helm binary the local composite
    # action installs, so that action must be proven identical to the trusted
    # revision BEFORE `uses:` executes it. The proof itself stays in Python
    # (`verify_trusted_local_action.py`) so this job keeps contributing no
    # opaque inline shell to the trusted Cross build policy's surface contract.
    if "Verify trusted Kubernetes tools installer" not in chart_runtime_lint_body:
        planner_errors.append(
            "jobs.helm-chart must verify the trusted Kubernetes tools "
            "installer before installing Helm for the chart runtime lint"
        )
    if "Install Kubernetes tools" not in chart_runtime_lint_body:
        planner_errors.append(
            "jobs.helm-chart must install pinned Kubernetes tools before the "
            "chart runtime lint"
        )
    verify_installer_at = chart_runtime_lint_body.find(
        "Verify trusted Kubernetes tools installer"
    )
    install_at = chart_runtime_lint_body.find("Install Kubernetes tools")
    trusted_check_at = chart_runtime_lint_body.find(
        "Check node-agent chart runtime mounts"
    )
    proposed_check_at = chart_runtime_lint_body.find(
        "Validate proposed chart runtime lint (non-authoritative)"
    )
    if not (
        0 <= verify_installer_at < install_at < trusted_check_at < proposed_check_at
    ):
        planner_errors.append(
            "jobs.helm-chart must order trusted Kubernetes tools installer "
            "verification, Kubernetes tools install, trusted chart runtime "
            "lint, then non-authoritative proposed checker validation"
        )
    if "verify_trusted_local_action.py" not in chart_runtime_lint_body:
        planner_errors.append(
            "jobs.helm-chart must invoke verify_trusted_local_action.py before "
            "executing the local Kubernetes tools installer"
        )
    if 'python3 -I "$verifier" --self-test' not in chart_runtime_lint_body:
        planner_errors.append(
            "jobs.helm-chart must self-test the trusted local action verifier"
        )
    if not _TRUSTED_ACTION_ARCHIVE_RE.search(chart_runtime_lint_body):
        planner_errors.append(
            "jobs.helm-chart must materialize the trusted setup-kubernetes-tools "
            "tree with git archive rather than trusting the checkout"
        )
    if not _TRUSTED_ACTION_VERIFIER_RE.search(chart_runtime_lint_body):
        planner_errors.append(
            "jobs.helm-chart must compare the local setup-kubernetes-tools tree "
            "against the trusted archive before the action executes"
        )
    if 'action_dir=.github/actions/setup-kubernetes-tools' not in (
        chart_runtime_lint_body
    ):
        planner_errors.append(
            "jobs.helm-chart must verify exactly the setup-kubernetes-tools "
            "local action directory"
        )
    if "uses: ./.github/actions/setup-kubernetes-tools" not in chart_runtime_lint_body:
        planner_errors.append(
            "jobs.helm-chart must invoke ./.github/actions/setup-kubernetes-tools"
        )
    if "FERRUM_TRUSTED_HELM" not in chart_runtime_lint_body:
        planner_errors.append(
            "jobs.helm-chart must pin FERRUM_TRUSTED_HELM for authoritative "
            "rendered-manifest checks"
        )
    if "ferrum-k8s-tools/bin/helm" not in chart_runtime_lint_body:
        planner_errors.append(
            "jobs.helm-chart must point FERRUM_TRUSTED_HELM at the pinned "
            "installer helm binary"
        )
    if "check_node_agent_chart_runtime.py" not in chart_runtime_lint_body:
        planner_errors.append(
            "jobs.helm-chart must invoke check_node_agent_chart_runtime.py"
        )
    if "Check node-agent chart runtime mounts" not in chart_runtime_lint_body:
        planner_errors.append(
            "jobs.helm-chart must keep the node-agent chart runtime "
            "mounts step"
        )
    if (
        "Validate proposed chart runtime lint (non-authoritative)"
        not in chart_runtime_lint_body
    ):
        planner_errors.append(
            "jobs.helm-chart must validate the proposed chart runtime checker "
            "in a clearly non-authoritative step"
        )
    if 'proposed=.github/scripts/check_node_agent_chart_runtime.py' not in chart_runtime_lint_body:
        planner_errors.append(
            "jobs.helm-chart must run the proposed in-tree chart runtime "
            "checker for non-authoritative validation"
        )
    if 'python3 -I "$proposed" --self-test' not in chart_runtime_lint_body:
        planner_errors.append(
            "jobs.helm-chart must self-test the proposed chart runtime checker"
        )
    if not _PROPOSED_CHART_CHECKER_RUN_RE.search(chart_runtime_lint_body):
        planner_errors.append(
            "jobs.helm-chart must execute the proposed chart runtime checker "
            "against the checkout during non-authoritative validation"
        )
    if 'python3 -I "$checker" --self-test' not in chart_runtime_lint_body:
        planner_errors.append(
            "jobs.helm-chart must run the chart runtime lint self-test "
            "via isolated python3 -I"
        )
    if not _CHART_CHECKER_RUN_RE.search(chart_runtime_lint_body):
        planner_errors.append(
            "jobs.helm-chart must run the chart runtime lint against the "
            "checkout"
        )
    if 'git show "${base_ref}:${checker}"' not in chart_runtime_lint_body:
        planner_errors.append(
            "jobs.helm-chart must extract check_node_agent_chart_runtime.py "
            "from the trusted base on pull requests"
        )
    if 'git show "${MERGE_BASE_SHA}:${checker}"' not in chart_runtime_lint_body:
        planner_errors.append(
            "jobs.helm-chart must extract check_node_agent_chart_runtime.py "
            "from the merge-group base"
        )
    if (
        'trusted_checker="$RUNNER_TEMP/check-node-agent-chart-runtime.py"'
        not in chart_runtime_lint_body
    ):
        planner_errors.append(
            "jobs.helm-chart must stage the trusted chart runtime checker "
            "under RUNNER_TEMP"
        )
    if mesh_baselines_workflow_main(["--self-test"]) != 0:
        planner_errors.append(
            "mesh performance baselines workflow self-test failed"
        )
    if mesh_baselines_workflow_main([]) != 0:
        planner_errors.append(
            "mesh performance baselines workflow contract failed"
        )
    if coverage_workflow_main(["--self-test"]) != 0:
        planner_errors.append("coverage workflow verifier self-test failed")
    if coverage_workflow_main([]) != 0:
        planner_errors.append("coverage workflow shard-plan contract failed")
    if main_latest_image_workflow_main(["--self-test"]) != 0:
        planner_errors.append("main latest image publisher self-test failed")
    if main_latest_image_workflow_main([]) != 0:
        planner_errors.append("main latest image publisher contract failed")
    planner_errors.extend(published_image_tags_self_test())
    if ci_runtime_cache_main(["--self-test"]) != 0:
        planner_errors.append("CI runtime cache contract self-test failed")
    if ci_runtime_cache_main([]) != 0:
        planner_errors.append("CI runtime cache contract failed")
    # The scheduling decision above intentionally executes the trusted-base
    # planner on pull requests. Exercise the proposed planner here as data-plane
    # validation only: this verifier publishes no planner outputs and cannot
    # influence which jobs the trusted scheduler selected.
    if planner_self_test() != 0:
        planner_errors.append("proposed PR CI planner self-test failed")
    # The doc-parity drift check reads the checkout's parity test, so it runs
    # here with the proposed planner (same revision as the test), never from
    # the trusted-base self-test, which would compare the base input set with
    # a candidate test and refuse every change to the test's inputs.
    planner_errors.extend(validate_doc_parity_inputs(Path.cwd()))
    if ci_gate_replay_self_test() != 0:
        planner_errors.append("CI gate replay self-test failed")
    try:
        run_self_test()
    except AssertionError as error:
        planner_errors.append(f"Markdown link-check self-test failed: {error}")
    try:
        live_assertion_validator_self_test()
    except AssertionError as error:
        planner_errors.append(
            f"live-assertion artifact validator self-test failed: {error}"
        )
    if node_agent_chart_runtime_main(["--self-test"]) != 0:
        planner_errors.append(
            "proposed node-agent chart runtime lint self-test failed"
        )
    try:
        chart_runtime_findings = check_node_agent_chart_runtime()
    except (OSError, ValueError, NotADirectoryError, FileNotFoundError) as error:
        planner_errors.append(
            f"proposed node-agent chart runtime lint failed closed: {error}"
        )
    else:
        planner_errors.extend(chart_runtime_findings)
    planner_errors.extend(validate_artifact_gate_wiring())
    planner_errors.extend(artifact_gate_wiring_self_test())
    planner_errors.extend(error.format() for error in check_repository())
    planner_errors.extend(install_docs_contract_self_test())
    planner_errors.extend(check_install_docs_contract())
    planner_errors.extend(linux_gnu_abi_self_test())
    planner_errors.extend(check_linux_gnu_abi_contract())
    release_yml = Path(".github/workflows/release.yml").read_text(encoding="utf-8")
    planner_errors.extend(validate_release_workflow(release_yml))
    planner_errors.extend(release_attestation_self_test(release_yml))
    # Every workflow states its own GITHUB_TOKEN default instead of inheriting
    # the repository setting, and code-triggered workflows keep it read-only.
    planner_errors.extend(workflow_permissions_self_test())
    planner_errors.extend(workflow_permission_errors())

    # None of the governed live workflows carries a top-level `paths:` block any
    # more: `ambient-host-udp-live.yml` never did, and issue #3908 retired the
    # last three. Every one of them decides relevance from a trusted-base
    # classifier instead, so the documentation trigger set is read from the
    # classifiers rather than scraped from a workflow trigger — from
    # `LIVE_SUITE_DOCUMENTATION_PATHS` for the `live_suite_path_filter.py`
    # suites, and from the `node-waypoint-ebpf-live` suite of
    # `ci_runtime_plan.py`, which is the sole relevance authority for the
    # NodeWaypoint Kind/eBPF job.
    node_waypoint_doc_paths = {
        pattern.removeprefix("^").removesuffix("$").replace("\\.", ".")
        for pattern in CI_RUNTIME_SUITE_PATTERNS["node-waypoint-ebpf-live"]
        if pattern.startswith("^docs/") and pattern.endswith("$")
    }
    # Documentation no longer schedules the NodeWaypoint suite on a pull
    # request (it runs on every push to main), so an empty set is the
    # expected state; the parity checks below still bind any future doc
    # trigger to the PR planner's full-CI documentation set.
    required_full_ci_docs = LIVE_SUITE_DOCUMENTATION_PATHS | node_waypoint_doc_paths
    configured_live_doc_patterns = {
        pattern
        for patterns in SUITE_PATTERNS.values()
        for pattern in patterns
        if "docs/" in pattern
    }
    declared_live_doc_patterns = set(
        exact_path_patterns(LIVE_SUITE_DOCUMENTATION_PATHS)
    )
    if configured_live_doc_patterns != declared_live_doc_patterns:
        planner_errors.append(
            "live-suite documentation patterns must use the shared exact-path sets"
        )
    for path in sorted(required_full_ci_docs - FULL_CI_DOCUMENTATION_PATHS):
        planner_errors.append(
            f"PR planner must keep live-suite documentation `{path}` on full CI"
        )

    if not missing and not extra and not planner_errors:
        print(
            f"Required CI aggregate covers {len(REQUIRED_JOBS)} jobs; "
            f"{len(PATH_GATED_JOBS)} path-gated jobs and "
            f"{len(required_full_ci_docs)} live-suite docs enforce the CI plan."
        )
        return 0

    for job in missing:
        print(f"::error::jobs.test.needs is missing required job `{job}`", file=sys.stderr)
    for job in extra:
        print(
            f"::error::jobs.test.needs includes `{job}` but verify_required_ci.py does not document it",
            file=sys.stderr,
        )
    for error in planner_errors:
        print(f"::error::{error}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
