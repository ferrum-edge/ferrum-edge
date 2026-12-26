# CI/CD Pipeline Documentation

Ferrum Edge includes comprehensive CI/CD pipelines for automated testing, building, and releasing.

## Table of Contents

- [Pipeline Overview](#pipeline-overview)
- [Workflow Inventory](#workflow-inventory)
- [Rust CI caching and OIDC](#rust-ci-caching-and-oidc)
- [CI runtime caching (production images and FIPS)](#ci-runtime-caching-production-images-and-fips)
- [CI Pipeline (ci.yml)](#ci-pipeline-ciyml)
- [Release Pipeline (release.yml)](#release-pipeline-releaseyml)
- [Process supervision](#process-supervision)
- [How Releases Work](#how-releases-work)
- [Creating a New Release](#creating-a-new-release)
- [Binaries and Downloads](#binaries-and-downloads)
- [Image Signatures, SBOMs, and Provenance](#image-signatures-sboms-and-provenance)
- [Main latest image](#main-latest-image)
- [GitHub Actions Secrets](#github-actions-secrets)
- [Root Merge Gate Attestation](#root-merge-gate-attestation)
- [Customizing CI/CD](#customizing-cicd)
- [Troubleshooting](#troubleshooting)
- [CI implementation notes](#ci-implementation-notes)

## Pipeline Overview

CI validates pull requests, merge groups, and `main` with fast build profiles.
A merge to `main` additionally packages the tested Linux amd64 binaries into an
image artifact. CI itself does not publish to Docker Hub, GHCR, or GitHub
Releases. After a `main` push CI run succeeds, the separate **Main Latest
Image** workflow publishes a signed `main-<sha>` image for that commit and moves
the `latest` container tag forward to it. Its runs are serialized and only the
newest waiting commit is built, so intermediate commits may get no image; see
[Main latest image](#main-latest-image).

Production publishing starts from **Start Production Release**
(`release-dispatch.yml`). Run it on `main` with a version such as `v1.2.3`.
It validates the selected commit, creates the immutable tag, and starts the
separate `release.yml` production build and publishing workflow.

| Workflow | Trigger | Result |
| --- | --- | --- |
| CI (`ci.yml`) | PR, merge group, main push | Tests and fast verification builds; Linux CI image artifact on main |
| Start Production Release (`release-dispatch.yml`) | Manual, version input | Exact-commit validation and immutable tag creation |
| Release (`release.yml`) | `v*` tag push | Production binaries, multi-architecture images, signatures, SBOMs and GitHub Release |
| Main Latest Image (`main-latest-image.yml`) | Successful CI push run on `main` | Signed `latest` and `main-<sha>` development images; no binaries, no GitHub Release |

## Workflow Inventory

Workflow files live under `.github/workflows/`. Keep this table in sync when
adding, removing, or materially changing a workflow.

| Workflow file | Display name | Triggers | Role |
|---|---|---|---|
| `ci.yml` | CI | PRs, `merge_group`, push to `main`, manual | Required validation plus a Linux CI image artifact on `main`; no production publishing. The `Tests` check runs on PRs and merge-queue groups. |
| `coverage.yml` | Coverage | PRs, `merge_group`, push to `main`, weekly schedule, manual | Coverage planning/reporting and coverage floor enforcement; `Merge Coverage` is directly required on PRs and merge-queue groups. |
| `fips-build.yml` | FIPS Build Policy | PRs, `merge_group`, push to `main`, manual | Required FIPS feature-graph audit plus compile/clippy/handshake gate. Warm PR target <=30 minutes (p95 <=45); see [CI runtime caching](#ci-runtime-caching-production-images-and-fips). |
| `release-dispatch.yml` | Start Production Release | Manual version input | Validate the selected main SHA and create its version tag. |
| `release.yml` | Release | `v*` tag push | Versioned binary, GitHub Release, and Docker publishing after CI/Coverage validation. |
| `main-latest-image.yml` | Main Latest Image | `workflow_run` of CI on `main` (successful `push` runs only) | Serialized: builds the newest waiting CI-validated `main` commit (intermediate commits may be skipped), pushes and signs `main-<sha>`, then moves `latest` forward to it while that commit is on main's history and newer than the commit `latest` names. Never touches version tags. See [Main latest image](#main-latest-image). |
| `gateway-api-conformance.yml` | Gateway API Conformance | PRs, `merge_group`, push to `main`, weekly schedule, manual | Upstream Gateway API conformance lab; `Gateway API Conformance` is directly required on PRs and merge-queue groups. |
| `mesh-e2e-sidecar-live.yml` | Mesh E2E Sidecar Live Datapath | PRs, `merge_group`, push to `main`, manual | Release-blocking sidecar datapath validation; `Mesh E2E Sidecar Live` is directly required on PRs and merge-queue groups. |
| `cross-build-policy.yml` | Cross Build Policy | `pull_request_target` for PRs to `main`, `merge_group` | Read-only trusted-base validation of every PR-controlled ARM64 Cross configuration and invocation surface on PRs; merge-group mode verifies the synthesized combined SHA with `contents: read` only. Frozen surfaces compare pin-normalized text, and the same run governs pin changes: a changed external action pin must be an upstream release-tag commit that descends from the trusted pin ([automated action pin rotation](dependency-policy.md#automated-action-pin-rotation)). `Trusted Cross Build Policy` is directly required. |
| `ambient-host-udp-live.yml` | Ambient Host UDP Live Kernel | Every PR, `merge_group`, push to `main`, manual | Privileged live-kernel gate for Ambient host-network UDP capture (`ProxyHostUdpBackend`), plus a production-image contract job that proves the chart-selected `-ebpf-tools` runtime can execute the shell/iptables tool set while `-ebpf` stays distroless; relevance is decided by a trusted-base classifier and `Ambient Host UDP Live` reports on every run. Issue #4302 added the unconditional `push: main` trigger so publication can bind exact-main-SHA evidence. |
| `node-waypoint-ebpf-live.yml` | NodeWaypoint eBPF Live Datapath | Every PR, `merge_group`, push to `main`, manual | Live eBPF datapath validation in kind plus the production-image smoke. Relevance is decided by a trusted-base classifier and `NodeWaypoint eBPF Live` reports on every run; it is **not** a required live-suite check. |
| `istio-status-cas-live.yml` | Istio Status CAS Live | Every PR, `merge_group`, push to `main`, manual | Kind/apiserver competing-writer proof that Ferrum's Istio status CAS preserves foreign and Ferrum-owned conditions. Relevance is decided by a trusted-base classifier and `Istio Status CAS Live` reports on every run; **not** a required live-suite check. |
| `mesh-e2e-service-waypoint-live.yml` | Mesh E2E ServiceWaypoint Live Datapath | Every PR, `merge_group`, push to `main`, manual | Release-blocking kind suite for ServiceWaypoint L7 VirtualService and GAMMA Service-parent routing over HBONE (issues #7503, #7538, `tests/k8s/mesh_e2e_service_waypoint/`). Relevance is decided by the frozen trusted-base classifier and `Mesh E2E ServiceWaypoint Live` is publish-blocking in `.github/required-publication-checks.json` (PR enforcement takes effect once rulesets `20208307` and `24977662` are updated, and merge-group enforcement applies when a merge queue is enabled), failing closed if ServiceWaypoint L7 termination is absent or any `service_waypoint.*` assertion fails. |
| `cni-lifecycle-live.yml` | CNI Install Lifecycle Live | Every PR, `merge_group`, push to `main`, manual | Live CNI install/uninstall lifecycle recovery proof in kind. Relevance is decided by a trusted-base classifier and `CNI Lifecycle Live` reports on every run; **not** a required live-suite check. |
| `multicluster-federation-live.yml` | Multicluster Federation Live Datapath | PRs, `merge_group`, push to `main`, manual | Release-blocking multicluster federation datapath validation; `Multicluster Federation Live` is directly required on PRs and merge-queue groups. |
| `multicluster-poller-partition-live.yml` | Multicluster Poller Partition Live | PRs, `merge_group`, push to `main`, manual | Release-blocking two-CP/two-DP trust/discovery partition and bounded last-good-retention validation; `Multicluster Poller Partition Live` is directly required. |
| `dependency-audit.yml` | Dependency Audit | Weekly schedule, manual | Scheduled supply-chain governance beyond the per-PR audit gate. |
| `fuzz.yml` | Fuzz | Weekly schedule, manual | Sanitizer-backed libFuzzer lane for hostile parser targets; see [fuzz.md](fuzz.md). |
| `fuzz-smoke-main.yml` | Fuzz Sanitizer Smoke | Push to `main`, manual | The bounded AddressSanitizer libFuzzer budget (`-runs=512`, `-max_total_time=8`, all ten targets) on every push to `main`, each push its own run of its own commit: serialized, never cancelled, and `queue: max` so a pending run is queued rather than replaced (backlog, not extra work, on busy days). Not a required check, so its ~55-minute sanitizer build no longer holds main's `CI` run open. Byte-frozen (`FUZZ_SANITIZER_SMOKE_WORKFLOW`); see [Admitted fuzz/property lane](#admitted-fuzzproperty-lane). |
| `scaling-regression.yml` | Scheduled Scaling Regression | Weekly schedule, manual | Runs the 30k proxy scale and 10k proxy load-stress tests excluded from PR CI. A follow-on publisher upserts a `severity:high` issue when the matrix is red. Publisher jobs share `scaling-gate-publisher` with `queue: max` and `cancel-in-progress: false` so overlapping weekly/daily work stays queued; GitHub does not guarantee FIFO, so issue mutation is generation-aware and close is compare-and-set against the recorded run id. |
| `scaling-gate-freshness.yml` | Scheduled Scaling Gate Freshness | Daily schedule, manual | Fail-closed freshness check of the latest scaling-regression run on `main`. Only a completed success within eight days may close that issue; a newer failure, cancel, timeout, skip, or in-progress run keeps it open, as does stale or missing history. The publish step runs even when static verification fails so a broken contract cannot stay silent. Shares the generation-aware publisher concurrency group (`queue: max`). |
| `performance-regression.yml` | Performance Regression | Twice-weekly schedule (Mon, Thu) on `main`, manual | Out-of-band self-relative overhead benchmark, Criterion microbenchmarks, and the protocol-perf / mesh-baseline static contracts. Not a PR or main-push check; a red run marks that `main` tip as regressed. |
| `protocol-perf-regression.yml` | Protocol Performance Regression | Weekly schedule, manual | Scheduled multi-protocol throughput/latency regression with churn, soak, resource plateaus, reload-under-load, versioned alert-only budgets, and machine-readable trends. Not a required PR check; see [protocol_perf_regression.md](protocol_perf_regression.md). |
| `h1-tls-post-regression.yml` | H1 TLS POST Historical Baseline | Weekly schedule (Wed) on `main`, manual | Paired same-runner HTTP/1.1 TLS POST/echo throughput of the `main` tip against the historical reference pinned in `tests/performance/multi_protocol/h1_tls_post_reference.json`; gates the paired ratio per payload size, alerts on rolling-ratio drift, downgrades noisy-runner verdicts to provisional. Manual dispatch accepts a reference SHA override for matched-host bisects. Not a required PR check; see [protocol_perf_regression.md](protocol_perf_regression.md#historical-baseline-h1-tls-post-check). |
| `mesh-performance-baselines.yml` | Mesh Performance Baselines | Manual (`workflow_dispatch`) and reusable (`workflow_call`) | Provenance-complete collection of mesh Criterion + HBONE/DNS E2E baseline artifacts for [#3332](https://github.com/ferrum-edge/ferrum-edge/issues/3332) on pinned `ubuntu-26.04`. Uploads `mesh-performance-baselines-<sha>`; fails selected-suite acceptance when gates are false (artifacts still upload); does not invent `baseline.md` numbers. |
| `prune-stale-prs.yml` | Prune Stale PRs and Branches | Schedule, manual | Repository hygiene for stale PRs/branches. |
| `perf-benchmark.yml` | Multi Protocol Performance Benchmark | Manual | Multi-protocol benchmark suite for selected refs. |
| `payload-size-benchmark.yml` | Payload Size Performance Benchmark | Manual | Payload-size benchmark suite for selected refs. |
| `comparison-benchmark.yml` | Gateway Comparison Benchmark | Manual | Cross-gateway comparison benchmarks. |
| `gateways-protocol-benchmark.yml` | Gateways Protocol Benchmark | Manual; dispatched weekly on `main` by `gateways-protocol-benchmark-daily.yml` | Gateway/protocol benchmark harness. Dispatch inputs select a 64 KiB HTTP/2 stream window, a connection-per-RPC gRPC client and a published `main-<sha>` revision baseline; see the harness README. |
| `gateways-protocol-benchmark-daily.yml` | Gateways Protocol Benchmark (Weekly) | Weekly schedule (Wed), manual | Dispatches the full `gateways-protocol-benchmark.yml` matrix (every protocol and gateway, 30 s per payload size, 100 connections, 3 iterations, no baseline arm) on `main` once a week, so cross-run trends exist within the artifact retention window. It holds only `actions: write` to dispatch, runs nothing itself, and skips a tick while an earlier bot-dispatched run is unfinished. A separate dispatcher is needed because the benchmark's `benchmark` job is frozen by the trusted Cross policy and reads its workload from `inputs.*`, which a `schedule` event leaves empty. Not a required check. |
| `alloc-per-request.yml` | Allocations Per Request | Manual; PRs on its own paths run contracts only | Allocator calls per proxied request on the H1, reqwest, direct H2, gRPC and H3 paths from a `bench-h1-profile` build, optionally against a baseline SHA on the same runner ([#6022](https://github.com/ferrum-edge/ferrum-edge/issues/6022)). Not a required check. |
| `benchmark-harness-tests.yml` | Benchmark Harness Tests | PRs and push to `main` on `tests/performance/multi_protocol/**`, manual | Runs the multi-protocol benchmark harness's own tests: `cargo test --test metrics_tests` for worker/error accounting and `python3 -m unittest` for the `benchmark_validity.py` sample and scenario rules. That package is not a workspace member, so the `Tests` aggregate never builds it. Not a required check. |
| `pool-internal-profile.yml` | Pool Internal Profile | PRs on the pool profiler's own paths, twice-weekly schedule (Mon, Thu) on `main`, manual | Observer-feature lint/contract checks; manual same-host measurement campaign. Optional. See [Optional PR lanes](#optional-pr-lanes-and-post-merge-validation). |
| `h1-internal-profile.yml` | H1 Internal Profile | PRs on the H1 profiler's own paths, twice-weekly schedule (Mon, Thu) on `main`, manual | Observer-feature lint/cadence/trace-fixture checks; manual measurement campaign. Optional. |
| `udp-internal-profile.yml` | UDP Internal Profile | PRs on the UDP profiler's own paths, twice-weekly schedule (Mon, Thu) on `main`, manual | Observer-feature lint/contract checks; manual measurement campaign. Optional. |
| `connection-saturation-benchmark.yml` | Connection Saturation Benchmark | Manual | Connection saturation benchmark suite. |
| `scale-benchmark.yml` | Resources Scale Benchmark | Manual | Large resource/config scale benchmark suite. |
| `ci-latency-report.yml` | CI Latency Report | Manual, weekly schedule, and PR/push on its own sources | Read-only Actions-API latency report for [#4672](https://github.com/ferrum-edge/ferrum-edge/issues/4672): queued time, execution, serial dependency waves, attempt numbers, cancellations and whole-required-set completion. Holds `contents: read` + `actions: read` only, dispatches nothing, and is **not** a required check. |
| `root-merge-gate-attestation.yml` | Root Merge Gate Attestation | Manual (`workflow_dispatch` on `main` only) | Records an audit approval from the human root for one exact independently reviewed PR head. The live rules require no approval, so it is not currently a merge gate; see [Root Merge Gate Attestation](#root-merge-gate-attestation). |
| `base-image-digest-refresh.yml` | Base Image Digest Refresh | Weekly schedule, manual | Resolves the current `@sha256:` digest for each pinned Dockerfile `FROM`/`ARG` image tag and opens an ordinary PR with every non-workflow consumer of a drifted pin rotated, including the distroless runtime base. It uses only its own `GITHUB_TOKEN`, so its required CI does not start on its own; a maintainer reopens the PR to run every required check, then reviews and merges it (see `docs/dependency-policy.md`). |
| `dependabot-auto-merge.yml` | Dependabot Auto-Merge | `pull_request_target` (opened, reopened, synchronize) for PRs to `main` | Queues merge-commit auto-merge on Dependabot's own non-major PRs using only `GITHUB_TOKEN`, and withdraws it after any non-Dependabot push. GitHub merges only once every required check passes. It checks out no PR content. See [automated dependency merges](dependency-policy.md#automated-dependency-merges). |
| `trusted-policy-candidate.yml` | Trusted Policy Candidate | PRs and push to `main` on `.github/scripts/**` or `.github/workflows/**` | Read-only `Candidate policy self-test`: runs the candidate `verify_required_ci.py` and the candidate Cross verifier's `--self-test`; nothing consumes its output. Not a required check. |
| `benchmark-harness-lockfile.yml` | Benchmark Harness Lockfile | PRs on the multi-protocol harness `Cargo.toml`/`Cargo.lock` | Fails on lockfile drift and retains the expected lockfile. Optional. |
| `mesh-benchmark-lockfile.yml` | Mesh Benchmark Lockfile | PRs and push to `main` on the mesh benchmark manifests, manual | Checks the `tests/performance/mesh` locked dependency graph. Optional. |
| `h3-proof-preflight.yml` | H3 Proof Preflight | PRs on its own paths, manual | H3 observer compile and hosted self-tests. Optional. |
| `h3-live-comparison.yml` | H3 Live Comparison | PRs on its own paths, manual | H3 feature contracts and fixtures on PRs; manual dispatch runs the calibrated H3 payload campaign. Optional. |
| `rr-build-comparison.yml` | RoundRobin Build Comparison | PRs and push to `main` on its own paths, manual | Evidence-contract checks; manual dispatch runs a paired RoundRobin comparison against a chosen ancestor SHA. Optional. |
| `windows-confinement.yml` | Windows File Confinement | PRs and push to `main` on `src/tls/source/**`, `src/tls/mod.rs`, `tests/windows_confinement_tests.rs`, `src/lib.rs`, `src/config/{file_loader,env_config,conf_file}.rs`, `src/plugins/mod.rs`, `custom_plugins/**`, `build/**`, `proto/**`, `vendor/**`, Cargo/toolchain/build configuration, or its own file; manual | Runs the dedicated `windows_confinement_tests` target (`windows_confined_files`) natively on `windows-latest` with a main-only-save `Swatinem/rust-cache` (`ci-windows-confinement`) and fast dev/test profile settings, including the elevated case-sensitive NTFS directory test that is `#[ignore]`d elsewhere. Every unit shard runs on Linux, where these tests compile out ([#6540](https://github.com/ferrum-edge/ferrum-edge/issues/6540)). Fails when fewer tests run than the module holds. Optional. |
| `codeql.yml` | CodeQL | PRs and pushes to `main` (actions, c-cpp, python); Mon/Thu 01:11 UTC and manual (all four languages, including Rust) | CodeQL advanced setup replacing default setup. The ~2h Rust analysis runs only on the twice-weekly schedule and manual dispatch, never on PRs. Optional. |
| `compose-fixture-qualification.yml` | Compose Fixture Qualification | PRs on `docker-compose.yml`, `docker-compose.tls-test.yml`, `setup_db_tls.sh`, `check_compose_fixtures.sh`, and the workflow itself; manual | Disposable Compose fixture boundary checks. Optional. |
| `sqlite-volume-smoke.yml` | SQLite Volume Smoke | PRs on `scripts/smoke_sqlite_volume.sh`, `scripts/smoke_sqlite_volume_verify.py`, `Dockerfile.release`, and the workflow itself; manual | Runs `scripts/smoke_sqlite_volume.sh` anonymously against the published release image on Ubuntu with Docker. Optional. |
| `h2-cpu-profile.yml` | H2 and gRPC CPU Profile | PRs on its own paths, manual | H2/gRPC CPU profile contracts on PRs; manual dispatch runs the profile campaign; see [h2_cpu_profile.md](h2_cpu_profile.md). Optional. |
| `mesh-runtime-benchmark.yml` | Mesh Runtime Benchmark | Manual | Mesh data-plane head-to-head; see [mesh_runtime_benchmark.md](mesh_runtime_benchmark.md). |
| `agent-launcher-tests.yml` | Agent Launcher Tests | PRs and push to `main` on `.agents/skills/**` and the workflow itself, manual | Resolver and launcher tests for `.agents/skills`, with stub executables only. Optional. |
| `mesh-runtime-harness-tests.yml` | Mesh Runtime Harness Tests | PRs and push to `main` on `tests/performance/mesh_runtime/**` and its harness scripts, manual | Standalone harness tests/contracts. Optional. |

### CI Pipeline Flow

```text
PR / merge group / main push
    -> trusted CI plan
    -> fast unit, integration, functional, live, lint and build checks
    -> Tests aggregate
    -> main only: package tested Linux amd64 gateway and CNI into an image
       -> version smoke checks -> short-lived Actions image artifact
```

PRs and main pushes compile Linux only with `pr-build`. Merge groups retain
fast macOS compile checks and a Windows link check. Unit and functional test
artifacts use dev/test profiles; performance regression uses `ci-release`.
Production fat-LTO builds and the isolated GNU ABI build are release work.
Kernel eBPF remains optimized because kernel verifier acceptance depends on
optimized bytecode. Scheduled/manual performance benchmarks retain their own
optimized profiles so their measurements remain meaningful.

### Required checks and merge queue

Branch protection / repository rulesets for `main` must require these ten
GitHub Actions check names (exact spelling; source app is **GitHub Actions**,
app id `15368`). The same ten are the publish-blocking set: see
[Publish-blocking required checks](#publish-blocking-required-checks).

| Required check name | Owning workflow | Owning job |
|---|---|---|
| `Tests` | `.github/workflows/ci.yml` | `test` |
| `Merge Coverage` | `.github/workflows/coverage.yml` | `coverage-merge` |
| `Gateway API Conformance` | `.github/workflows/gateway-api-conformance.yml` | `gate` |
| `Mesh E2E Sidecar Live` | `.github/workflows/mesh-e2e-sidecar-live.yml` | `gate` |
| `Mesh E2E ServiceWaypoint Live` | `.github/workflows/mesh-e2e-service-waypoint-live.yml` | `gate` |
| `Trusted Cross Build Policy` | `.github/workflows/cross-build-policy.yml` | `verify` |
| `Multicluster Federation Live` | `.github/workflows/multicluster-federation-live.yml` | `gate` |
| `Multicluster Poller Partition Live` | `.github/workflows/multicluster-poller-partition-live.yml` | `gate` |
| `Ambient Host UDP Live` | `.github/workflows/ambient-host-udp-live.yml` | `gate` |
| `FIPS Build & Test` | `.github/workflows/fips-build.yml` | `fips-build` |

The launch-readiness lane, including `Launch Readiness Integrity`, was removed
(#4010); there is no automated go/no-go launch verdict, and the context must be
dropped from the branch ruleset's required contexts if still listed, or pull
requests will wait on a check that can never report.

Each owner declares a `merge_group` (`types: [checks_requested]`) trigger in
addition to its existing `pull_request` / `pull_request_target` / `push` /
schedule / manual triggers. Merge queues run required checks on the
`merge_group` event against a synthesized `gh-readonly-queue/main/...` commit.
`github.sha` / `merge_group.head_sha` is the exact code under validation;
`merge_group.base_sha` is the queue base. Workflows must not read
`github.event.pull_request.*` on `merge_group` (those fields are absent) and
must not silently fall back to a base/`main`-only check. Path-sensitive skips
are allowed only when that base/head range is derived successfully; otherwise
the required check fails closed or runs fully.

Concurrency groups include the event name and a PR number or merge-group head
SHA so a merge-group run cannot cancel an unrelated PR (or another group).

Required-check ownership validation accepts one fail-closed workflow layout:
the root jobs mapping is spelled as a literal block `jobs:`, job IDs are plain
mapping keys indented by two spaces, and direct job fields are mapping keys
indented by four spaces. Flow-form root/job mappings, explicit mapping keys,
alternate job indentation, and mapping indirection are rejected across the
complete workflow collection. Quoted, escaped, expression, and block-scalar
values remain supported inside a canonical direct `name` field; alias and tag
values are conservatively treated as possible owners.

**`merge_group` runs execute candidate workflow YAML.** GitHub loads workflow
files for a `merge_group` event from the synthesized queue commit, so unlike
`pull_request_target` there is no trusted-base copy of the workflow itself.
Merge-group runs still read their *executable inputs* from the payload base
(`verify_cross_build_policy.py`, `pr_ci_plan.py`, `live_suite_path_filter.py`
are all extracted from `merge_group.base_sha`), but the surrounding job
definition is candidate-supplied. The protected-file boundary therefore rests
on the queue's entry precondition: a merge queue admits a pull request only
after its required checks have already passed **on the pull request**, and the
PR-side `Trusted Cross Build Policy` run executes the base branch's workflow
under `pull_request_target` and rejects any change to
`.github/workflows/cross-build-policy.yml` or
`.github/scripts/verify_cross_build_policy.py`. Consequences for operators:

- Do **not** follow the common "trigger required checks on `merge_group` only"
  advice for these ten owners. Every owner must keep reporting on the pull
  request as well, and all ten must stay *required* so a failing PR-side check
  blocks queue entry. `verify_required_ci.py` enforces both the `merge_group`
  trigger and an unfiltered `pull_request` / `pull_request_target` trigger for
  each owner.
- `merge_group.base_sha` is the group's parent commit — the base branch tip
  plus any entries already ahead of this one in the queue — not necessarily the
  current `main` tip. Every entry ahead of it cleared the same required checks
  against its own base before being queued, which is what keeps the payload
  base usable as a trusted baseline.
- **GitHub Actions `pull_request_target` policy on public repositories.**
  GitHub restricts `pull_request_target` on public repositories by default,
  causing workflows triggered by it to fail at startup (`startup_failure`)
  unless an Actions policy permits them. This repository configures a narrowly
  scoped repository Actions policy allowing `pull_request_target` and
  `merge_group` solely for `.github/workflows/cross-build-policy.yml` (which
  declares both `pull_request_target` and `merge_group`) and
  `.github/workflows/dependabot-auto-merge.yml` (which declares only
  `pull_request_target`). Pull requests from a fork into this repository use
  this repository's policy; public forks or mirrors running `Trusted Cross
  Build Policy` on pull requests targeting their own `main` branch must
  configure an applicable Actions policy allowing the event.

**Live main-branch settings (read-only API snapshot, 2026-10-15 07:24 UTC).**
Read from `GET /repos/ferrum-edge/ferrum-edge/rules/branches/main`, the
individual repository and organization rulesets, and
`GET /repos/ferrum-edge/ferrum-edge/branches/main/protection`: on that date, org
ruleset `24977662` required the historical nine workflow files run from `main`
(`ci.yml`, `coverage.yml`, `gateway-api-conformance.yml`,
`mesh-e2e-sidecar-live.yml`, `cross-build-policy.yml`,
`multicluster-federation-live.yml`, `multicluster-poller-partition-live.yml`,
`ambient-host-udp-live.yml`, and `fips-build.yml`); org ruleset `24979476`
required a pull request with 0 approvals; and repo ruleset `20208307` and
classic branch protection required those same historical nine checks (all
contexts in the table above except `Mesh E2E ServiceWaypoint Live`, app id
`15368`, non-strict). Adding `.github/workflows/mesh-e2e-service-waypoint-live.yml`
to org ruleset `24977662` and `Mesh E2E ServiceWaypoint Live` to repo ruleset
`20208307` activates PR enforcement for the tenth check (and merge-group
enforcement whenever a merge queue is enabled). No approving review, stale-review dismissal, review-thread
resolution, or `merge_queue` rule was enforced, and none of the rulesets is a
no-bypass ruleset: `OrganizationAdmin` bypasses all three (`bypass_mode:
pull_request` on the org rulesets, `always` on the repo ruleset, which also
admits `RepositoryRole` id `5`), and classic protection had
`enforce_admins=false`. `can_approve_pull_request_reviews` read `true`.
These observations describe only the read time. Re-query both APIs after any
settings change and before claiming administrator enforcement, bypass
behavior, approval requirements, or merge-queue enforcement.

`.github/scripts/verify_required_ci.py` statically enforces merge_group
triggers, unfiltered `pull_request` / `pull_request_target` triggers,
check-name parity, event-aware SHA/base markers, and concurrency markers for
all ten owners.

### Publish-blocking required checks

`.github/required-publication-checks.json` is the canonical inventory of all
ten required product checks: Tests, Merge Coverage, Gateway API Conformance,
Mesh E2E Sidecar Live, Mesh E2E ServiceWaypoint Live, Trusted Cross Build Policy,
Multicluster Federation Live, Multicluster Poller Partition Live, Ambient Host
UDP Live, and FIPS Build & Test.

Both `release-dispatch.yml` and `release.yml` run
`verify_publication_gate.py --enforce release` for the exact selected commit.
The gate proves main ancestry, canonical workflow identity, correct event/ref,
and successful completion of every matching run. Missing, failed, cancelled,
skipped, stale, or ambiguous evidence blocks release. Tests is bound to the
canonical CI check suite; trusted policy evidence is bound to the associated
merged PR head. A policy override does not fabricate successful evidence: a
commit landed with a failed trusted check is not a releasable commit.

For Trusted Cross Build Policy, the gate enumerates repository-wide
`pull_request_target` runs for the associated merged PR's exact head SHA and
selects `.github/workflows/cross-build-policy.yml`. GitHub records ruleset-required
runs under a separate workflow identity, so the file workflow's runs endpoint
does not contain them. Each selected run must authenticate as either the resolved
file workflow id or a reviewed integer id in the entry's `required_workflow_ids`
pin list (currently `382932593`) with the exact URL
`https://api.github.com/repos/ferrum-edge/ferrum-edge/actions/required_workflows/{id}`.
The latter also requires an active `main` branch `workflows` rule for the same
path, this repository's numeric id, and `refs/heads/main`. Any same-path entry
in the effective `main` branch rules referencing another repository or ref blocks
publication. Name, path, SHA, event, repository, head repository, and PR branch
checks apply to both identities.
Every repository-wide run must have a non-empty string path before selection;
identified other-path runs are ignored, and every selected run must complete
successfully. Run listings require unique run ids, a stable non-negative integer
`total_count`, and a short final page whose collected count equals that total.
GitHub's 1,000-result search cap or inconsistent totals block publication.
Branch-rule listings also require a short final page, and the permitting sweep
freshly reads identities, rules, and evidence.
Push-based evidence continues to use the file workflow identities and endpoints.

The optional `required_workflow_ids` field is allowed only for `pr_head` evidence
and must contain a non-empty list of unique positive integers. Unknown required
identities block even when their URLs are self-consistent and today's rules match.
Rotating the ruleset to a new id blocks publication until a reviewed protected
change updates the inventory pin. GitHub's deprecated `required_workflows` API
cannot query a pinned identity's historical source. Acceptance therefore trusts
that administrators have not re-pointed its rule between execution and
publication; such administrator changes are outside this gate's trust model.
The pin and current rule checks do not prove the individual run's historical
source repository/ref.

A Dependabot merge made by `dependabot-auto-merge.yml` passes every trusted
check, but GitHub starts no `push` workflows for a merge queued through
`GITHUB_TOKEN`. That merge commit therefore has no push-to-`main` evidence of
its own. Release from the next maintainer merge on top of it, which carries the
bump and its own evidence.

Ordinary main validation has no publication-evidence polling job. The Gateway
API workflow reports its own conformance result; it does not wait for unrelated
suites or re-evaluate a merged PR's admission verdict. The manual release
request and tag-triggered release each verify the complete, unpartitioned
inventory. Neither can omit a required check. There is no automatic main
publisher.

The trusted base freezes the production publisher, release dispatcher, input
validator, evidence verifier, and inventory. Changes to these controls require
a reviewed policy update. Ordinary PRs cannot approve their own policy changes.
`verify_required_ci.py` checks inventory parity with the required product set.
The CI policy rejects production publishing jobs and write permissions in
`ci.yml`; its protected image job only builds, smokes, and uploads an Actions
artifact. No release profile, ABI requirement, signature, or SBOM is removed
from the production pipeline.

### Release Pipeline Flow

```
Manual Start Production Release on main (version input, e.g. v0.2.0)
    -> Validate exact main commit -> Create version tag
    -> Tag push starts Release
    └─► Validate tag matches the Cargo.toml package version
            └─► Validate tag target has the complete publish-blocking required-check set for the exact SHA
            └─► Four-target native matrix (linux-x86_64 / macos-x86_64 /
                macos-aarch64 / windows-x86_64) + isolated linux-aarch64 Cross job
                    └─► Push versioned Docker images to Docker Hub and GHCR
                            └─► Create Docker manifest tags
                                    ├─► Sign and attest final manifest digests,
                                    │   then verify signatures, subjects,
                                    │   provenance, and SPDX SBOMs
                                    └─► Create GitHub Release with binaries
                                            └─► Fail-closed publication gate
                                                requires attestation success
                                                (retracts an unverified release)
```

## Rust CI caching and OIDC

Rust jobs in `ci.yml` restore and save through `Swatinem/rust-cache`, set up by
`.github/actions/setup-rust-ci` (or a direct `rust-cache` step in the few jobs
that do not use it), with the checksum-pinned local `setup-sccache` compiler
cache. Pull requests and merge groups restore only; only a lane's designated
producer saves, and only on a push to `refs/heads/main`.

No `ci.yml` job may request `id-token: write`, job-scoped or workflow-level
(the trusted Cross policy's `nonpublishing_ci_errors`; the BoringCache backend
that needed it was removed in issue #6573). OIDC is used only by `release.yml`
and `main-latest-image.yml` for signing and attestation. A same-repository pull
request can still add the permission to its own workflow copy for that run; no
external service trusts this repository's OIDC tokens (the BoringCache Machine
connection was revoked on 2026-11-14).

## CI runtime caching (production images and FIPS)

Issue #3888 cuts the production-Dockerfile and FIPS PR gates that were taking
60–83 minutes on cold sequential builds, without dropping distroless, eBPF,
clippy, claimed-feature, or handshake coverage.

**Warm PR target.** Each of `Production Dockerfile eBPF image smoke` and
`FIPS Build & Test` should complete in **<=30 minutes** on a warm cache, with a
documented **p95 <=45 minutes**. Hosted evidence is three consecutive warm
`pull_request` runs after this change lands (same cache keys, no
`force_cold_cache`), plus job summaries that record phase durations, cache
hit/miss, restored bytes, and `github.run_attempt` retry amplification.
A `workflow_dispatch` input `force_cold_cache` skips restore so a hosted
cold-cache run still proves every live contract within the existing job
timeouts.

**Production images.** The ordinary `runtime` and distroless `runtime-ebpf`
targets build in parallel with `docker/build-push-action`. Both import public,
target-specific GHCR BuildKit caches. The ordinary target uses
`ghcr.io/ferrum-edge/ferrum-edge-buildcache:default-v1-linux-amd64-runtime`;
the eBPF image shares Ambient's `ambient-v1-linux-amd64-runtime-ebpf` cache.
Neither recipe restores or saves an Actions cache archive.

Relevant pushes and manual dispatches on `refs/heads/main` in
`ferrum-edge/ferrum-edge` select the ordinary image writer, with
`contents: read` and `packages: write`. All other events select the anonymous
reader with only `contents: read`. The aggregate requires the selected recipe
to pass and the other to be skipped. Both recipes build the same Dockerfile,
`runtime` target and `pr-build` profile, load the image locally and run the
same executable and distroless inventory checks. They publish no production
image. Only the warm main writer exports `mode=max` registry cache metadata;
cache export failure fails that job. An absent registry cache can cold-build.

`force_cold_cache` skips registry login, import and export. Image-build timing
includes registry transfer; BuildKit logs establish actual layer reuse.
Telemetry reports unknown registry hit/bytes, without inventing an Actions
restore hit or measured size. Existing default-image Actions archives expire
under LRU, with no further writes from this workflow. No cache limit, package
visibility or spending setting is changed. The cache package is public, and
both the `default-v1-linux-amd64-runtime` and
`ambient-v1-linux-amd64-runtime-ebpf` manifests are fetchable anonymously.

The Dockerfile declares `ARG FEATURES` after the shared apt and manifest layers
so those two feature sets reuse toolchain work. A trusted-base copy of
`.github/scripts/ci_runtime_plan.py` reads a NUL-delimited
`git diff --name-only --no-renames -z` listing. Skip only when every decoded
path is safe, none is sensitive, and every remaining path is on the explicit
non-sensitive allowlist; a missing planner, a truncated listing, an empty
listing, an unknown path, or an unsafe path (every C0 control including
tab/newline, DEL, invalid UTF-8, absolute, traversal) fails closed toward
running. In the FIPS workflow, every trusted-tree lookup, proposed-entry check,
materialization target, post-write hash check, and invocation names the literal
`.github/scripts/ci_runtime_plan.py` path. The trusted Cross scanner rejects a
mutable path alias, so the validated base blob cannot be written somewhere else
while PR-controlled planner bytes remain at the executed path. Filenames in the
plan summary are JSON-escaped then HTML-escaped
inside `<code>` so a hostile name cannot break Markdown.

**FIPS.** `FIPS Feature Policy` stays a cheap always-on graph audit; the
required `FIPS Build & Test` aggregate needs it and fails unless it succeeded.
The trusted-base planner (`ci_runtime_plan.py`) classifies each PR diff into
one of three scopes:

- `none`: non-Rust/non-FIPS changes skip the expensive compile/clippy/test
  jobs while `FIPS Feature Policy` and the aggregate still run.
- `compile`: ordinary `pull_request` Rust/test changes outside
  FIPS/TLS/build-graph surfaces run `fips-compile` and `fips-clippy`
  (`--lib --tests -D warnings`) to catch FIPS feature-gate compile errors,
  while offloading the three `fips-claimed-checks` shards, `fips-test-build`,
  and `fips-test` to FIPS-sensitive PRs, `merge_group`, every `push` to
  `main`, and `workflow_dispatch`.
- `full`: FIPS/TLS/DTLS/build-graph/workflow changes, `merge_group`, `push` to
  `main`, `workflow_dispatch`, and any unknown or unclassifiable diff run the
  full matrix (compile, claimed-profile checks, clippy, test-binary precompile,
  and policy/key-admission/handshake tests).

All four Cargo jobs (`fips-compile`, `fips-claimed-checks`, `fips-clippy`, and
`fips-test-build`) pin identical build settings (`CARGO_BUILD_JOBS=3`,
`CARGO_PROFILE_{DEV,TEST}_DEBUG=0`, `CARGO_PROFILE_{DEV,TEST}_SPLIT_DEBUGINFO=off`,
`CARGO_PROFILE_{DEV,TEST}_CODEGEN_UNITS=256`) so `Swatinem/rust-cache` keys
stay aligned (`CARGO_BUILD_JOBS` feeds the cache key) and matching Cargo
dependency units (`aws-lc-fips-sys` and shared non-dev crates) stay
fingerprint-compatible across the exact `target/` producer handoff (test and
claimed-profile jobs still compile their own feature/dev-dependency units).
Compile, claimed-profile
`cargo check`, clippy `-D warnings`, and the policy/key-admission/handshake
tests share one cache layer plus an immutable artifact handoff:

- **Stable rust-cache fallback.** `shared-key` is
  `ci-fips-contract-${{ hashFiles(...) }}` over the manifest/lockfile, Cargo
  config, root build script, FIPS workflow, claimed-profile policy,
  `src/fips/**`, and `vendor/**`. Pinned `Swatinem/rust-cache` uses `shared-key`
  and ignores a sibling `key:` input whenever `shared-key` is set, so the
  contract hash must live in `shared-key` (no ignored `key:` /
  `add-job-id-key` wiring). Automatic toolchain, environment, manifest, and
  lockfile hashing stays enabled. This layer is **not** SHA-scoped, so
  AWS-LC/compiler work stays warm across commits. `fips-compile` may save it
  (`save-if` false for fork PRs); the three ordinal `fips-claimed-checks`
  shards, `fips-clippy`, and `fips-test-build` restore it with `save-if: false`
  and never publish. The test job does not restore build caches.
- **Immutable producer handoff (same-run channel and inter-run warm
  source).** A successful non-cold `fips-compile`
  packages its exact `target/` producer tree, the
  checkout's Git tree identity, and a `fips-producer-identity` member that
  records source SHA, run id, and run attempt as a zstd tar
  (preserving executable modes that artifact ZIP extraction would normalize)
  and publishes it as the one-day run artifact
  `fips-producer-handoff-${{ github.event.pull_request.head.sha || github.sha }}-${{ github.run_id }}-${{ github.run_attempt }}`.
  Pull-request events use `github.event.pull_request.head.sha` rather than the
  synthetic merge SHA so a manual run of the same branch head can address the
  artifact; other events fall back to `github.sha`.
  This is intentionally not a repository cache: concurrent CI writers
  empirically evicted a 4.15 GB late cache handoff within three minutes, and
  the former run-attempt-scoped `actions/cache` producer key
  (`fips-producer-<sha>-<run_id>-<run_attempt>`) was repeatedly LRU-evicted
  out of the shared 10 GB quota between the producer's save and the five
  consumers' restores, while a `rerun --failed` could never succeed because
  consumers at attempt N asked for a key the skipped producer only saved at
  attempt 1. Run artifacts sit outside that quota, and the artifact name's
  attempt suffix exists only so a full rerun can republish without an
  immutable-name conflict.

  The three claimed-profile shards, clippy, and `fips-test-build` download
  the handoff with the attempt-independent pattern
  `fips-producer-handoff-<sha>-<run_id>-*` and `merge-multiple: false`. The
  pinned download action flattens a single matching artifact's payload
  directly into the channel directory; two or more matches extract each
  artifact into a child directory named after that artifact. Promotion admits
  both layouts, binds the attempt from the `fips-producer-identity` member
  packaged at the front of the tar (never from the consumer's
  `github.run_attempt`), requires child directory names and payload identity
  to agree, and rejects mixed files and directories, extra entries, symlinks,
  and malformed identity. It then promotes the newest matching attempt, so a
  failed-job rerun reuses the artifact the skipped producer published at an
  earlier attempt. They never publish this channel. Each
  claimed shard filters the policy checker's single inventory by ordinal
  modulo three and fails closed if it selects no profile. Those consumers run
  in parallel after the build-only compile producer, so test-binary precompile
  does not sit on the claimed-profile/clippy critical path. Unlike the former
  cache channel (whose saves were fork-gated), the artifact channel is
  fork-usable, so fork pull requests get the same exact compile-to-consumer
  reuse and the same fail-closed promotion.

  GitHub also deletes a workflow run's artifacts when that same run is fully
  rerun, so warm evidence uses separate `workflow_dispatch` runs. Each
  dispatch names
  the exact source run ID and attempt; the pinned download action requests only
  `fips-producer-handoff-${{ github.event.pull_request.head.sha || github.sha }}-<run_id>-<run_attempt>` from that run
  in the current repository. A promoted artifact — same-run or explicitly
  requested — must contain a
  real tar payload that extracts to a real `target/` directory or the
  consuming job fails closed (an older artifact's extra `.cache/sccache` member
  is ignored). The archive carries the
  producer
  checkout's Git tree identity; promotion requires an equal, clean current
  checkout, preventing a synthetic PR merge tree from masquerading as the same
  branch head after its base changes. Because checkout gives identical source
  files newer mtimes than archived outputs, the promoting job refreshes
  only regular files under `target/` after validating that tree and a real,
  nonsymlink FIPS executable. Every refreshed file receives one common
  reference timestamp: Cargo compares a unit's outputs with dependency outputs,
  so independently generated `touch` times can themselves make a dependency
  look newer and invalidate its dependents.

  Cargo also includes the resolved `RUSTC_WRAPPER` executable identity in its
  artifact hashes, so any wrapper would break exact `target/` reuse across
  jobs. The FIPS Cargo jobs therefore install no compiler-cache wrapper and
  clear `RUSTC_WRAPPER` and `CARGO_BUILD_RUSTC_WRAPPER` at job level; the
  immutable exact-target channel is the FIPS compiler cache. (They used to
  install `setup-sccache` and then stop and clear it before Cargo ran, and
  still cached, packed and reported its empty store; #7285 removed that.) These two controls keep Cargo from rebuilding
  content-identical outputs without allowing a partial, fork, cold,
  mismatched-tree, or runner-unique-compiler restore to masquerade as current.
  `force_cold_cache` skips both handoff download and upload. Run artifacts
  cannot populate another ref's shared cache.

`fips-test-build` precompiles the complete FIPS `unit_tests` and
`integration_tests` executables and stages digest-bound copies in an
immutable same-run artifact together with `fips-test-identity`. The test job
downloads the run-scoped, attempt-wildcard pattern
`fips-test-binaries-<run_id>-*` with `merge-multiple: false`. A single
matching artifact flattens `unit_tests`, `integration_tests`, `manifest.json`,
and `fips-test-identity` into the channel directory; multiple matches create
per-artifact child directories. Validation admits both layouts, binds the
attempt from `fips-test-identity` (never from the consumer's
`github.run_attempt`), requires directory names and payload identity to agree,
rejects malformed artifact names and paths, selects the newest attempt, then
rejects unexpected bundle names, symlinks, path escapes, and SHA-256
mismatches before executing the two binaries directly. A failed-job rerun can
therefore reuse the artifact
from the successful `fips-test-build` prerequisite that GitHub skipped in the
new attempt. Fresh-checkout source mtimes cannot make Cargo repeat test-only
compile/link work.
Non-cold consumers fail closed if no producer handoff for their source
SHA/run_id exists. Fork pull requests restore the rust-cache fallback only
and cannot save it; GitHub confines
`pull_request` writes to `refs/pull/.../merge`, not the default branch.

`force_cold_cache` skips every cache restore/save and the producer-handoff
download, packaging, and upload while still executing the
live contracts. The immutable same-run test artifact is transport, not a warm
cache, so forced-cold and fork runs can execute the exact binaries produced by
their own `fips-test-build` job without publishing shared state. rust-cache
`cache-on-failure` remains on the compile producer so
ordinary failing jobs can publish stable dependency work when post-job cleanup
still runs. The producer handoff is packaged and uploaded by main steps after
the locked
profile build and
before rust-cache's post cleanup, which strips workspace crates from `target/`
before saving the stable fallback. Example plugins stay out of the FIPS
artifact (`FERRUM_CUSTOM_PLUGINS` is unset). Job summaries record rust-cache
hit/miss from the action output as **stable fallback**, same-run producer
handoff promotion as an evidence-backed **hit** (a missing handoff fails the
job rather than recording a fabricated miss), and the
explicit inter-run handoff artifact as **hit / miss** (never as a fabricated
hit). Measured restored bytes are the restored `target/` directory for rust-cache
(its Cargo registry and git bytes are not exposed) and the on-disk `target/`
directory for the promoted producer handoff. The
required `FIPS Build & Test`
aggregate depends on `fips-test-build` and fails closed if that test-binary
producer does not succeed (accepting a skip only on `pull_request` when the
trusted planner selected `scope=compile`).

**Trust boundary.** Untrusted `run:` steps never receive GitHub Actions cache
write credentials. `setup-sccache` installs a checksum-pinned
`mozilla/sccache` GitHub release (Linux/macOS/Windows, the x86_64 and
aarch64 archives actually used by callers) and does **not** invoke
`mozilla-actions/sccache-action`, which exports `ACTIONS_RUNTIME_TOKEN` and
`ACTIONS_RESULTS_URL` into `GITHUB_ENV`. A fail-closed assertion before cargo
refuses to continue if those variables are present in a `run:` environment
(values are never printed). The installer publishes an empty
`FERRUM_SCCACHE_BIN` sentinel first, then sets `RUSTC_WRAPPER` to that
checksum-verified path only; it never puts sccache on `PATH`. The install
root is the fixed, job-private `${RUNNER_TEMP}/ferrum-sccache-bin`, removed
and recreated before the verified copy: rust-cache hashes the wrapper path
into its key, and a randomized root made every lane unrestorable (#4643). It persists
`SCCACHE_GHA_ENABLED` as empty so a later step cannot re-enable the
credential-bearing GHA backend. Install failure clears the rustc wrapper and
continues uncached. Compiler outputs use a 2 GiB local directory that no
lane persists (the restored `target/` already skips dependency compilation),
and the FIPS and fuzz-smoke jobs do not install it at all (#7285).
Production-image caches use pinned
BuildKit registry imports and trusted-main exports. PR recipes remain
`permissions: contents: read`; only the mutually exclusive trusted-main
publisher receives `packages: write`. Static checks live in
`.github/scripts/verify_ci_runtime_cache.py`. The cache-credential gate is
structural: `fips-build.yml` may invoke only a closed allowlist of pinned
actions and the one local shell-only composite `setup-fast-linker`. Extracted `uses` must match that allowlist with exact
occurrence counts, so inserting a duplicate of an already-admitted
checkout, rust-cache, artifact, toolchain, or local action fails. Each
`actions/checkout` step must keep the current-repository / default-ref /
default-root contract: `persist-credentials: false` and no `repository`,
`ref`, or `path` redirection (including equivalent quoted, escaped, or
dynamic spellings). Each checkout has exactly one inspectable `with:` mapping,
so duplicate-key shadowing cannot hide the effective inputs. Those local actions
must remain `using: composite`
with `run:` steps only — no nested `uses:`, so no inline or third-party
JavaScript carrier can reach the Actions toolkit credential environment.
Alternate YAML spellings of `uses` (flow mappings, unbraced flow pairs,
quoted/escaped/multiline keys, explicit keys, anchors, aliases, tags,
merge keys, block scalars, templates, compact-sequence siblings after a
block scalar, and non-comment `#` data in plain flow scalars) are
rejected fail-closed rather than treated as an absence of invocations.
The contiguous
`exportVariable` token deny remains defense in depth; it does not catch
computed property forms such as `core["export" + "Variable"]` on its own.
It is scanned over every slot except the **document-root** `description:`
metadata **scalar**, which GitHub renders and never evaluates:
`setup-sccache/action.yml` is whole-file digest-frozen by the Cross build
policy, so the installer that enforces the credential boundary has to stay free
to document the toolkit call it refuses. The carve-out is that one key at
column zero — its plain or quoted scalar plus its correctly delimited block
body — and nothing else. A root `description:` whose value is a flow mapping,
flow sequence, explicit complex value, or any other non-scalar shape stays
scanned: it is not rendered string prose, and a nested `&anchor` inside a flow
collection is not a leading node property, so blanking it would hide the token
while an alias could still feed it into executable data. Nested `description:`
keys are **not** exempt: an action or
`workflow_dispatch` input description is `core.getInput('description')`, an
`env:`/`with:` entry is `process.env.description`, and any other nested mapping
is data some `run:` body can read, so a carrier parked there could rebuild the
forbidden property (`core[process.env.description]`) with no contiguous token
left on the line. A root `description:` carrying a leading `&anchor`, `*alias`,
or `!tag` is scanned too, because an anchored scalar is reachable by alias from
an executable slot, and only the first root `description:` is exempted because a
second one is a duplicate key rather than more rendered metadata. A
`description:`-shaped line inside a `run:` body is stepped
over as shell, a `- description:` item is a sequence entry rather than the root
mapping, and quoted or suffixed key spellings keep the full scan.

`node-waypoint-ebpf-live.yml` carries **no workflow-level `paths:`** trigger
filter (issue #3908). A `paths:` list lives in the pull request's own checkout,
so the same commit that broke a Docker build input or the NodeWaypoint datapath
could delete its own trigger and the workflow would never start — the trusted
planner cannot force a gate for a run that does not exist. The workflow now
triggers unconditionally on `workflow_dispatch`, `pull_request`, `merge_group`
(`checks_requested`), and `push` to `main`, and the trusted-base planner is the
only relevance authority. `verify_ci_runtime_cache.py`
(`check_governed_live_trigger_shape`) rejects a restored `paths:` /
`paths-ignore` filter and requires all four events.

Required aggregate jobs (`Production Dockerfile eBPF image smoke`, `FIPS Build
& Test`) use an **exact-boolean contract**: skip only on `relevant == 'false'`,
run expensive jobs only on `relevant == 'true'`, and fail closed when planning
succeeds but the output is blank or malformed (neither exact `true` nor exact
`false`).

### NodeWaypoint relevance

The same trusted plan job emits a second exact boolean,
`node_waypoint_relevant`, from the `node-waypoint-ebpf-live` planner suite.
On a pull request that suite is scoped to **NodeWaypoint-owned paths only**:

- the BPF program tree and its userspace side: `ebpf/`, `src/ebpf/`,
  `src/capture/`;
- every `src/proxy/node_waypoint_*` module;
- the live harness, `tests/k8s/node_waypoint_ebpf_live/`;
- the workflow and the image/toolchain inputs it executes:
  `node-waypoint-ebpf-live.yml`, `Dockerfile`, `Dockerfile.release`,
  `Dockerfile.iproute2-layer`, `Dockerfile.ebpf-tools-layer`, `.dockerignore`,
  `.github/scripts/stage_iproute2_runtime.sh`, and the local actions
  `package-ferrum-runtime-image`, `setup-kubernetes-tools`, `setup-rust-ci`,
  `setup-sccache`, `setup-fast-linker`, and `setup-bpf-linker`.

The `src/proxy/node_waypoint_` entry is a **prefix**, not a file list. The
historical scope enumerated `src/proxy/` file by file and was already stale
when it was frozen: `node_waypoint_ingress_capture.rs` and the four
`node_waypoint_udp_*.rs` modules were the only gate for the
`node_waypoint.udp.*` and `node_waypoint.dtls.*` live assertions, yet they
were skipping it. A new NodeWaypoint proxy module is sensitive by
construction.

Broad mesh surfaces are **not** NodeWaypoint-sensitive on a pull request. This
covers `src/modes/mesh/`, `src/plugins/mesh/`, `src/k8s_controller/`,
`charts/ferrum-mesh/`, `src/modes/node_agent.rs`, the HBONE and mesh TCP proxy
files (`hbone_pool.rs`, `hbone_proxy.rs`, `mesh_tcp_egress.rs`,
`mesh_tcp_inbound.rs`), `src/proxy/netns_capture.rs`, and the shared
`tests/k8s/lib/`. A pull request that changes them is still validated by:

- the ordinary unit, integration, and functional shards;
- the branch-protection-required mesh live suites whose trusted filters own
  those paths: Mesh E2E Sidecar Live, Multicluster Federation Live, Gateway
  API Conformance, and Ambient Host UDP Live (which covers `node_agent.rs`,
  `netns_capture.rs`, `src/capture/`, and the chart);
- this suite in full on every push to `main`.

`NodeWaypoint eBPF Live` is not branch-protection-required, so a
NodeWaypoint-only regression from a shared mesh change turns up on `main` and
is reverted before a release cut. A replay of 656 merged pull requests
(2026-08-24 to 2026-09-23) through `decide_relevance` moved the live job from
128 PRs (19.5%) to 41 (6.2%). That is 87 fewer runs of about 28.7 minutes
each, or roughly 2,500 runner-minutes per 30 days. The old scope's top
triggers were `src/modes/mesh/` (43), `src/plugins/mesh/` (25),
`charts/ferrum-mesh/` (21), and `src/k8s_controller/` (17).

Ordinary `src/**`, `vendor/**`, `.cargo/**`, `rust-toolchain.toml`, and
`custom_plugins/**` changes still start the workflow for the production-image
smoke. They skip the 120-minute Kind/eBPF live job unless they also match the
scope above. The live job uses `if: ${{ !cancelled() &&
needs.production-dockerfile-plan.outputs.node_waypoint_relevant != 'false' }}`:
`!cancelled()` defeats implicit success-based skip propagation while allowing
superseded runs to stop. On an active run, a trustworthy exact `false` is the
only planner verdict that skips the live job. A missing trusted planner (adoption PR), planner
failure, unknown path, or blank/malformed NodeWaypoint verdict fails closed
toward running.

`node-waypoint-ebpf-live-gate` (check name `NodeWaypoint eBPF Live`) is the
always-reporting aggregate for that live job. It fails when relevance planning
fails, reports green when the planner proved exact `false`, and otherwise
reports whatever the live job did. It is deliberately **not**
branch-protection-required; `verify_required_ci.py` asserts it stays out of
`REQUIRED_MERGE_GROUP_WORKFLOWS` and `DEDICATED_REQUIRED_CHECKS`. The
production-image contract keeps reporting separately through `Production
Dockerfile eBPF image smoke`, so an image-relevant but live-irrelevant change
is still gated on the images without paying for the Kind/eBPF cluster.

The `node-waypoint-ebpf-live` planner suite also covers
`Dockerfile.ebpf-tools-layer` and the local composite actions the live job
executes (`setup-rust-ci`, and through it `setup-sccache` and
`setup-fast-linker`, plus `setup-bpf-linker`). The retired `paths:` list reached
the workflow for the tools layer but the planner then skipped every job, and it
named none of the toolchain actions at all, so an edit to one could change what
the live datapath compiled without re-running it.

## CI Pipeline (ci.yml)

The CI workflow is triggered by every pull request, every merge-queue
`merge_group` check request, and every push to `main`.
The independent, read-only `CI Policy` job runs the trusted Cross verifier's
workflow scan on every CI event, including light-mode PRs. It starts alongside
`CI Plan`, so policy validation overlaps application compilation instead of
adding its full runtime before compilation can begin. The verifier's own
static self-tests are not repeated on every event: they run in
`trusted-policy-candidate.yml` whenever the verifier or a workflow changes,
which is the only time their verdict can move.
`Tests` directly needs both jobs and unconditionally rejects failed, cancelled,
skipped, or missing policy results and missing/invalid completion output. The
`verified=true` output is written only after the complete verifier succeeds;
it is never cached. Light mode does not exempt either planning or policy.
Main's Linux image packaging still needs `Tests`, so policy failure blocks it.
The directly required `Trusted Cross Build Policy` workflow and all ten
required product checks keep their existing identities and release contracts.

Both `CI Plan` and `CI Policy` independently pin trusted source before any
trusted Python executes: on PRs they fetch the base branch from the repository,
require that its live tip descends from the event base, and resolve it to an
immutable SHA; merge groups use the payload base SHA and verify the checkout
matches the group head; main/manual runs use the triggering checkout SHA.
All checkouts are read-only and keep credentials unpersisted, including forks.
Each job uses its own pinned snapshot if main advances between their fetches.
Planner outputs never choose the trust source, and missing trusted planner or
verifier modules are fatal rather than falling back to candidate code.

CI Plan also performs a cheap diff against the pinned base to reject changes
to the two already-frozen policy files (`verify_cross_build_policy.py` and
`cross-build-policy.yml`) before allocating application builders. The one
change it admits is a pin-only change of `cross-build-policy.yml`, which the
trusted verifier decides (`--pin-normalized-equal`). `Trusted Cross Build
Policy` then governs the pins themselves
([automated action pin rotation](dependency-policy.md#automated-action-pin-rotation)).
This is only an early rejection: it does not replace the full policy scan or
admit policy migrations. Other invalid changes can still spend compilation minutes before
the parallel policy verdict arrives. If the immutable-base guard rejects a
legitimate workflow migration, resolve it through reviewed policy governance,
never by suppressing checks or synthesizing successful release proof.

The verifier reuses only lexical results (#4668): shell tokens and executable
basenames are held in per-process LRU caches of at most 2,048 entries, inputs
over 4,096 characters bypass the cache, nothing persists across runs, and
policy decisions are never cached because they depend on dispatcher and
opaque-stdin scopes. Before that change, CI Plan's Cross verifier step took
5m09s in [PR run 34005446618](https://github.com/ferrum-edge/ferrum-edge/actions/runs/34005446618)
and 6m56s in [merge-group run 33973581181](https://github.com/ferrum-edge/ferrum-edge/actions/runs/33973581181),
and a local `cProfile` run of `--self-test` recorded 1,315,116 shell
tokenizations and 16,979,146 executable basename lookups. Before the parallel
split (#4680), CI Plan's policy step took 316s in [main run 34016773796](https://github.com/ferrum-edge/ferrum-edge/actions/runs/34016773796);
no post-adoption improvement has been measured. To compare scheduling, use
matched source SHA, toolchain, runner class, cache state, and event kind, and
measure plan completion (CI Plan `completed_at` minus workflow start), policy
overlap (CI Policy runtime intersected with application compilation), and
runner-minutes (all job runtime, including failed or cancelled speculative
work).

The `CI Plan` job selects `full` or `light` mode and, inside full mode, a
per-job gate for every compile-based job. Pull requests and merge-group runs
whose entire diff is limited to ordinary documentation, `.agents/**`,
`.claude/**`, Markdown outside `vendor/`, or license files use light mode and
preserve a fast `Tests` aggregate without starting the Rust/build matrix.
Exceptions that always select full mode: anything under `vendor/` or
`charts/`, `docs/prometheus_metrics.md` / `docs/prometheus_metric_contract.json`,
the release-note documents the changelog/upgrade-guide parity unit test embeds
(`CHANGELOG.md`, `docs/upgrade_guide.md`, `docs/migrations.md`; they also set
`run_rust`, so a release-notes-only PR runs
`tests/unit/config/changelog_upgrade_parity_tests.rs`; the Prometheus docs set
`run_rust` too, for the unit metric parity tests),
and the dependency-governance docs (`docs/dependency-policy.md`,
`docs/vendored-patch-lifecycle.json`, `docs/upstream-*`); see `pr_ci_plan.py`
`is_lightweight_path`.
Documentation-only changes never schedule a live datapath suite on a pull
request.

### Pull-request gating and main-only validation

A pull request runs only the validation its diff can affect; every push to
`main` runs everything. The planner (`pr_ci_plan.py`, executed from the
trusted base) emits one `run_*` output per job group and the `Tests`
aggregate accepts a skipped job only when its gate was `false`. To keep older
un-rebased PR workflows safe during rollout, the `pr_ci_plan.py` CLI emits the
legacy broad `run_rust` union by default and switches to the granular split
below only when `ci.yml` passes `FERRUM_CI_PLAN_GRANULAR_GATES=1`:

| Gate | Schedules | Pull-request trigger surface |
|---|---|---|
| `run_rust` | Unit Tests (`test-unit`) | `src/`, root-crate `tests/` (except `tests/k8s/` and `tests/performance/`), `charts/` (`chart_helpers_parity_tests.rs`), `Dockerfile*` (`container_base_pinning_tests.rs`), `examples/hbone_perf_fixture.rs`, `PERFORMANCE_TREE_WORKSPACE_INPUTS`, `custom_plugins/`, `ebpf/`, `proto/`, `vendor/`, Cargo/toolchain/`build.rs`/`build/`, `.config/nextest.toml`, `ferrum.conf`, `openapi.yaml`, `deny.toml`, `ci.yml`, the Rust setup actions, `run_unit_ci.py`/`test_unit_ci.py`, the Prometheus metric contract and reference (`docs/prometheus_metric_contract.json`, `docs/prometheus_metrics.md`), and `DOC_PARITY_TEST_INPUTS` (`CHANGELOG.md`, `docs/upgrade_guide.md`, `docs/migrations.md`) |
| `run_lint` | Lint (`clippy --all-targets -D warnings`) | `src/`, root-crate `tests/` (except `tests/k8s/` and `tests/performance/`), `examples/*.rs`, `clippy.toml`/`.clippy.toml`, and build-graph inputs (skipped on pure release-note/OpenAPI/`ferrum.conf`/metric-doc/ClickHouse-DDL PRs) |
| `run_integration` | Integration Tests (`test-integration`) | `src/`, `tests/integration/`, `tests/integration_tests.rs`, `tests/unit/plugins/jwks_auth_support.rs`, shared test helpers/fixtures/certs (`tests/{common,scaffolding,support,fixtures,certs}/`), `Dockerfile*`, `schemas/clickhouse/`, `openapi.yaml`, `ferrum.conf`, and build-graph inputs |
| `run_functional` | Functional Tests (`test-functional`) | `src/`, `tests/functional/`, `tests/functional_tests.rs`, shared test helpers/fixtures/certs (`tests/{common,scaffolding,support,fixtures,certs}/`), `ferrum.conf`, and build-graph inputs |
| `run_plugin_hardening_redis` | Plugin Hardening Redis Regression | `src/plugins/{request_deduplication,hmac_auth,jwks_auth,rate_limiting,ws_rate_limiting,ai_rate_limiter,ai_semantic_cache,ai_transcript_audit,response_mock,serverless_function,a2a_gateway,charged_decode,grpc_web,mod}.rs`, `src/plugins/utils/` (including `dpop.rs` and `redis_rate_limiter.rs`), `src/dns/`, `src/policy_path.rs`, core proxy/config/modes/TLS/pool/util modules, `tests/functional/functional_redis_rate_limiting_test.rs`, `tests/functional/functional_ai_plugins_test.rs`, shared test helpers/fixtures/certs, `ferrum.conf`, and build-graph inputs (covers deduplication, HMAC v2/DPoP shared replay, HTTP `test_rate_limiting_redis`, and `ai_semantic_cache` Redis quarantine; skipped on unrelated plugins and non-Redis subsystems on PRs; runs on every push to `main`) |
| `run_artifacts` | Build Test Artifacts (selective targets) | `run_integration`, `run_functional`, `run_plugin_hardening_redis`, `run_helm`, or `run_vendor_patches`; compiles and archives only the test targets and binaries required by active downstream consumers (all targets on `push` to `main` and `workflow_dispatch`) |
| `run_acme` | ACME Feature Tests (`--features acme`, own job) | `src/tls/`, `tests/acme_dns01/`, `tests/unit/tls/`, build graph |
| `run_conformance` | Mesh Conformance Tests | `tests/conformance/`, mesh/xDS/k8s translation modules, build graph |
| `run_service_integration` | Service Integration (testcontainers) | `tests/service_integration/`, service discovery, the LDAP/Kafka/OIDC/introspection/chargeback plugins, DB loaders, build graph |
| `run_ebpf_build` | Build eBPF Programs | `ebpf/` |
| `run_ebpf_userspace` | Build eBPF Userspace Loader | `src/ebpf/`, `src/capture/`, node-agent modes, `ebpf/`, build graph |
| `run_fuzz_smoke` | Fuzz Smoke (property tests) | `fuzz/`, `src/fuzz_support.rs`, the parsers it links, `Cargo.*`, `vendor/` |
| `run_platform_build` | Build (`pr-build` profile, `cloud-secrets`) | build graph, `src/secrets/`, the binary entry points |
| `run_vendor_patches` | Vendored Patch Regressions | `vendor/`, `Cargo.*`, toolchain |
| `run_dependency_audit` | Dependency Audit (cargo-deny) | `Cargo.*` (root and every standalone workspace), `deny.toml`, `vendor/`, `ebpf/`, the dependency-policy and vendored-patch lifecycle docs, the advisory/lifecycle scripts, the standalone manifest inventory |
| `run_standalone_cargo` | Standalone Cargo Workspaces (fmt + `cargo check --locked --all-targets`) | Rust/proto sources and any `Cargo.*` / toolchain file under `fuzz/` or `tests/performance/`, the root build graph the path-dependent crates compile, the gateway modules the fuzz targets and mesh benches call (`src/config/`, `src/modes/mesh/`, `src/xds/`, `src/identity/`, `src/load_balancer*`, `src/fuzz_support.rs`, the called plugins/proxy parsers), the manifest inventory, `ci.yml` |
| `run_helm` | Helm Chart | `charts/`, Dockerfiles, the Kubernetes-facing runtime modules, chart lint scripts |
| `run_secrets_backends`, `run_pkcs11` | Secret Backends, PKCS#11 SoftHSM | unchanged feature-scoped surfaces |
| `run_ebpf_kernel_live`, `run_netns_capture_live`, `run_two_cluster_live` | the three privileged ci.yml live suites | only their owner modules and harnesses; never the Cargo build graph |

The same principle governs the dedicated workflows. `fips-build.yml` compiles
the FIPS profile on a pull request whenever a compiled Rust input changes. The
trusted `ci_runtime_plan.py` `fips-build` suite prints `scope=full` for
FIPS-specific logic (`src/fips/`, `src/tls/`, `src/dtls/`, `src/cli.rs`,
`src/gateway_entry.rs`, `src/config/env_config.rs`, `src/modes/control_plane.rs`,
the provider-installing listeners, the FIPS-aware tests and unit/integration
test registration files, the Cargo feature graph, `docs/fips.md`, and the
gate's own workflow/scripts) and `scope=compile` for
every other compiled Rust input (`src/`, `tests/` outside `tests/k8s/` and
`tests/performance/`, `benches/`, `proto/`, `custom_plugins/`). Both print
`relevant=true`. Issue #5828: PR #5825 added inline test code under
`src/http3/` that used quinn constructors missing under
`--no-default-features --features fips`, skipped every FIPS lane, and broke
`FIPS clippy` on `main`. A `compile` scope runs the FIPS compile producer and
FIPS clippy over the lib and test targets, while `fips-claimed-checks`,
`fips-test-build`, and `fips-test` run on `scope=full` PRs, `merge_group`,
every `push` to `main`, and `workflow_dispatch`.

`coverage.yml` skips every instrumented shard on a pull
request unless the coverage controllers themselves change; the Kind live
suites (`live_suite_path_filter.py`, `ci_runtime_plan.py`) fire only for their
own harness, tooling, and the Kubernetes-facing modules they exist to test.
Editing `.github/workflows/ci.yml` does not schedule the Gateway API,
multicluster, sidecar, or Ambient Host UDP Kind suites: they are separate
workflows that never execute `ci.yml`, and each still runs in full on every
push to `main`. Their own workflow file remains a trigger.
The performance regression check is fully out of band: `performance-regression.yml`
runs twice a week (Monday, Thursday) against the tip of `main` (and on manual dispatch), never on a
pull request or a main push.
A regression in any of these on an ordinary source change turns `main` red
for that commit, which makes the commit ineligible for a production release
(see [Publish-blocking required checks](#publish-blocking-required-checks));
it does not cost every unrelated pull request a Kind cluster, and a pull
request that changes no compiled Rust input pays no FIPS build.

### Standalone Cargo workspaces

The root `Cargo.toml` declares no `[workspace]`, so the root `cargo fmt --all`
in CI Plan and every root compile/lint/audit job see only `ferrum-edge`. The
fuzz crate and the `tests/performance/**` harnesses (`backend_server`, `mesh`,
`mesh-dns-e2e`, `mesh-hbone-e2e`, `multi_protocol`, `payload_size`) each
resolve as a separate workspace with a committed `Cargo.lock`. Issues #5703,
#5704, #5707, and #5708 were all drift that only those separate workspaces
could show: rustfmt drift, a stale lockfile carrying vulnerable QUIC/HTTP/2
versions, a bench that stopped compiling when `Proxy` gained a field, and an
ignored lockfile.

`.github/scripts/standalone_cargo_manifests.py` inventories every manifest
outside the root package, `vendor/` (patched upstream copies owned by
`test-vendor-patches`), and `ebpf/` (the nightly BPF workspace owned by
`build-ebpf` and the eBPF cargo-deny step), skipping members of an ancestor
`[workspace]`. It has a `--self-test` and fails closed on an empty inventory.
Two consumers read it, so a new standalone crate is covered by the pull
request that adds it:

- `standalone-cargo` (**Standalone Cargo Workspaces**, gated by
  `run_standalone_cargo`, required through the `Tests` aggregate) runs
  `cargo fmt --manifest-path <m> --all -- --check` and
  `cargo check --locked --manifest-path <m> --workspace --all-targets` for
  each manifest from the repository root, so the root `rust-toolchain.toml`
  stable toolchain and `.cargo/config.toml` apply. A shared
  `CARGO_TARGET_DIR` lets the two path-dependent crates reuse one compile of
  the gateway library; the `ci-standalone-cargo` rust-cache lane is saved only
  on `main`. The formatting step prints rustfmt's diff; apply it with
  `cargo fmt --manifest-path <m> --all`.
- Both dependency-audit lanes (`dependency-audit` in `ci.yml`, weekly
  `dependency-audit.yml`) run `cargo deny ... check advisories` over each
  inventoried lockfile. See `docs/dependency-policy.md`.

### Optional PR lanes and post-merge validation

Only the required checks in the ten-check publication inventory are intended to
gate merges (all ten once rulesets `20208307` and `24977662` add
`Mesh E2E ServiceWaypoint Live`; until those rulesets are updated, PR merges
enforce the historical nine, and merge-group enforcement applies when a merge
queue is enabled). Every other workflow that runs on
a pull request is advisory, so its PR trigger is limited to the files that
workflow exists to test. Broader coverage for those workflows moves to a
twice-weekly run on the `main` tip: one run instead of one per merge (about 20
merges a day). A red scheduled run points at the merges since the previous run for revert or bisect. It is
also evidence against cutting a release from those commits, though it is not
part of the machine-enforced publication gate
(`.github/required-publication-checks.json`).

| Workflow | Pull-request trigger | Post-merge trigger |
|---|---|---|
| `pool-internal-profile.yml` | `src/pool_profile/**`, its macros, `tests/unit/gateway_core/pool_profile*`, its harness script/manifests/doc, the workflow | daily schedule on the `main` tip, covering every shared surface the observers hook into |
| `h1-internal-profile.yml` | `src/h1_profile/**`, `tests/unit/gateway_core/h1_profile*`, `tests/functional/h1_cadence_tests.rs`, its harness scripts/doc, the workflow | daily schedule on the `main` tip, covering every shared surface the observers hook into |
| `udp-internal-profile.yml` | `src/udp_profile/**`, its macros, `tests/unit/gateway_core/udp_profile*`, its harness script/manifests/doc, the workflow | daily schedule on the `main` tip, covering every shared surface the observers hook into |

In the 30 days before this change (646 merged pull requests), these three
workflows ran on 281, 203 and 131 pull requests. Only 5 of those 615 runs
would still trigger on the narrowed paths. The rest, at least 30,000
runner-minutes a month net of the daily runs, came from shared paths. See
[ci_pr_validation_review_2026_09_24.md](ci_pr_validation_review_2026_09_24.md).

**Auxiliary workflow concurrency.** Each path-filtered auxiliary workflow that
runs on pull requests declares a concurrency group:

```yaml
concurrency:
  group: ${{ github.workflow }}-${{ github.event_name == 'pull_request' && format('pr-{0}', github.event.pull_request.number) || format('run-{0}', github.run_id) }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
```

A new push to a pull request cancels that PR's superseded run. Pushes to
`main`, dispatches, and schedules get a unique `run-<id>` group, so they are
never cancelled and never displace a queued dispatch. `h3-live-comparison.yml`
keeps its own named group and likewise cancels only on `pull_request`, but its
manual dispatches also get a unique `run-<id>` group: `cancel-in-progress:
false` alone protects only a campaign that is already running (a group
otherwise holds one running and one pending run, and a later same-group
dispatch would replace the pending one), while the per-run group preserves
every queued manual campaign. `h3-proof-preflight.yml` uses its own group keyed
on the PR number or ref and always cancels the superseded run. The required workflows keep their own event-aware groups (see below).

**Measuring gate changes.** `.github/scripts/ci_gate_replay.py` replays merged
pull requests through two revisions of `pr_ci_plan.py`,
`live_suite_path_filter.py`, and every workflow's `on.pull_request.paths`. It
reports what each revision would have scheduled. It reads only Git objects and
dispatches nothing:

```bash
git fetch --shallow-since=2026-08-01 origin main   # enough history for the sample
python3 .github/scripts/ci_gate_replay.py --since 2026-08-24 --json /tmp/replay.json
```

Multiply the per-gate counts by hosted job durations to estimate the
runner-minutes a gate change saves.

### Main-push concurrency

Every workflow that runs on `push` to `main` keys its concurrency group on
the ref with `cancel-in-progress` **false** for pushes (superseded
`pull_request` / `merge_group` runs are still cancelled) — with two intentional
exceptions: `fuzz-smoke-main.yml` (`queue: max`) and `fips-build.yml`, which
keys `push` to `main` on `github.run_id` so overlapping pushes never evict a
pending exact-SHA FIPS run. For the ref-keyed workflows, a run in flight
finishes and at most one newer push waits behind it, so `main` converges on a
complete exact-SHA validation set instead of cancelling almost every run
before it can finish. Intermediate SHAs skipped by that coalescing carry no
evidence and are simply not releasable; after a burst of merges the tip is
validated by every workflow. Dispatch **Start Production Release** from a
quiet `main` and, if the gate reports a pending run, let it complete.

### Optional lanes that pin files outside their own paths

Several optional (not branch-protection-required) lanes trigger on
`pull_request` with a `paths:` filter over their own harness files. That is
enough when the lane only reads its own inputs, but a lane that pins a hash or
exact text of a file *outside* those paths goes stale silently: the PR that
edits the pinned file never runs the lane, and the drift surfaces only when a
later, unrelated PR happens to touch the lane's own files.

Such a lane must also trigger on `push: branches: [main]` with `paths:`
covering every repository file it pins, so a stale pin turns that main push's
run red on the commit that caused it. Its concurrency group follows
[Main-push concurrency](#main-push-concurrency): cancel superseded
`pull_request` runs only; main pushes and manual runs complete.

No current lane pins a file outside its own paths. A new optional lane whose
prepare script hashes files under `src/` (for example a `context_files` entry)
must add those files to its `push` paths and say so here. Lanes that hash only
their own assets or runtime evidence (the internal-profile and trace lanes)
need no extra trigger.

### Rust cache lanes

The repository cache is a 10 GB LRU quota, so lanes are few and owned.
`setup-rust-ci` restores for every job but saves only from the designated
lane producer (`save: "true"`) on a trusted `refs/heads/main` run; the
sccache local store is not persisted (the restored `target/` already
skips dependency compilation). Lanes: `ci-debug` (produced by Unit Tests;
shared by all 12 debug-profile jobs across `ci.yml` and
`ambient-host-udp-live.yml` through identical `CARGO_TERM_COLOR=always`,
`CARGO_NET_RETRY=10`, `CARGO_HTTP_MULTIPLEXING=false`, `CARGO_BUILD_JOBS=3`,
`CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_PROFILE_TEST_DEBUG=0`,
`CARGO_PROFILE_DEV_SPLIT_DEBUGINFO=off`, and
`CARGO_PROFILE_TEST_SPLIT_DEBUGINFO=off` env enforced by
`check_ci_debug_lane_profile_uniformity`), `ci-lint` (produced by Lint),
`ci-standalone-cargo` (produced by Standalone Cargo Workspaces), the main-only
`fuzz-property-smoke` lane (Fuzz Smoke's property build, line-tables-only
debuginfo), the registry-only `fuzz-sanitizer-smoke` lane
(`cache-targets: "false"`), `ci-coverage` (produced by the coverage `unit-core` shard, formerly `lib-unit`),
`ci-windows-confinement` (main-only save on `windows-latest` for `windows-confinement.yml`, keyed on NASM pin + detected `OPENSSL_SRC_PERL` path and version via `env-vars`),
and the separately governed FIPS contract lane. The direct eBPF-program cache also retains its main-push writer;
binary and benchmark sites are restore-only (`save-if: "false"`).

The planner runs `git diff --check` for PR/merge-group diff hygiene and disables
rename detection when classifying paths, so both the source and destination of a
rename are checked. `CI Plan` collects those paths as a NUL-delimited
`git diff --name-only --no-renames -z` stream (no newline `sort`) and parses
bytes fail-closed: a nonempty stream must be complete NUL-terminated UTF-8, and
every path must be a repository-relative `[A-Za-z0-9._+@~ /-]` name with no
absolute/dot/dotdot/empty components, C0/DEL, backslash, backtick, or other
unclassifiable punctuation. Malformed or hostile names select full mode, force
every job gate on, and are omitted from the step summary rather than
interpolated into Markdown. The same `--no-renames` fail-closed classification applies
to `coverage.yml` coverage planning and `gateway-api-conformance.yml` relevance
filtering on both `pull_request` and `merge_group` diffs.
(`performance-regression.yml` runs only on `schedule` and `workflow_dispatch`,
so its retained path classifier never sees a pull-request or merge-group diff and
schedules every benchmark.) Coverage planning skips every
instrumented shard on classifiable pull-request and merge-group diffs (the
`Merge Coverage` check reports success in under a minute); controller edits,
empty or unavailable diffs, and malformed/hostile path transport fail closed to
the full matrix, and push to `main`, schedule, and dispatch always run the full
matrix. The path-scoped shard classification is retained as
`select_scoped_plan` for diagnostics. The `Merge Coverage` aggregate verifies exact planned shard outcomes and
artifact presence so a skipped shard cannot false-green the required check.
Merge-group planning diffs
`merge_group.base_sha...HEAD` and executes the planner from that base SHA so a
queued planner edit cannot self-classify as light.
Any unrecognized path, an empty/unavailable diff, a mixed code-and-docs change,
a push to `main`, or a manual run fails over to full mode. The decision table
and its executable examples live in `.github/scripts/pr_ci_plan.py`. PR
decisions use the planner from the base branch when available, so a planner-only
edit cannot classify itself as light; edits to the planner therefore receive
the full matrix. The required-CI verifier also checks that documentation paths
used by live-suite filters remain in the planner's full-CI set.

`paths_classifiable` is a trust/transport version handshake between `CI Plan`
and the planner. Pull requests and merge groups execute the trusted-base
planner, so the change that introduces NUL transport still runs the older
newline-only planner that does not emit this flag. That older planner can treat
a NUL-delimited stream as one record and still print syntactically valid
`false` values for pre-existing Helm, mesh, and eBPF gates. Unless
`paths_classifiable` is exactly `true`, the controller force-runs every job
gate before writing `$GITHUB_OUTPUT`, even when those values look like valid
booleans. Narrow `true`/`false` gate values are honored only after the new
planner proves the NUL stream classifiable. Missing or invalid individual
outputs still fail closed to `true`. Unclassifiable and pre-handshake summaries
use the canned reason and never interpolate hostile paths.

The same trusted planner emits fail-closed job outputs for Helm, eBPF program
builds, three separate live suites (`run_ebpf_kernel_live`,
`run_netns_capture_live`, `run_two_cluster_live`), Secret Backends
(`run_secrets_backends`), and PKCS#11 SoftHSM (`run_pkcs11`). Each live job
reads only its own output. Pattern lists are derived from the files those jobs actually
compile and execute: kernel live is the BPF crate plus `src/ebpf/`, the
node-agent ingress-redirect helpers, `src/capture/` (`should_fallback_to_iptables`
via `kernel_probe`), and the loader-adjacent transparent bind
(`src/proxy/mod.rs` `create_proxy_socket` + `src/socket_opts.rs`); netns
capture live is the netns/TPROXY/SO_ORIGINAL_DST/UDP producer surfaces
(`src/proxy/host_udp_capture_live_tests.rs`, `src/proxy/udp_placement_migration.rs`) plus
the HBONE/mesh-runtime/MeshSubscribe/identity/TLS boundaries, backend dispatch,
TCP relay, route selection, and mesh policy the source-capture e2e tests
traverse; two-cluster live is mesh/HBONE/identity/SPIRE/east-west plus
`SO_ORIGINAL_DST`, mesh trust withdrawal, backend dispatch, route selection,
mesh policy, MeshSubscribe JWT helpers, the shared functional harness, and
`two_cluster_spire.sh`. Shared compile inputs
(`Cargo.lock`, `rust-toolchain.toml`, `.cargo/`, `vendor/`, `setup-rust-ci`)
still fire every live gate. The functional harness file schedules netns and
two-cluster only — kernel live tests live in `src/ebpf/loader.rs`, not that
file. CP-side trust serving (`src/grpc/cp_trust.rs`) stays isolated from all
three, while `src/grpc/cp_server.rs` schedules netns and two-cluster because it
owns the default JWT issuer shared by their functional fixture and production
MeshSubscribe client. The deliberate drops from the old `run_ebpf_live` union —
`src/k8s_controller/**`, `src/service_discovery/**` (except `mesh.rs`),
`src/grpc/{mod,cp_trust,cp_trust_health,configsync_lifecycle}.rs`,
`src/modes/control_plane.rs`, and `src/plugins/prometheus_metrics.rs` — are not
exercised by any of the three ci.yml live jobs and stay out of their gates;
they are instead covered by the dedicated live workflows or the always-run
cargo jobs. The shared `tests/k8s/lib/` Kind/SPIRE harness is likewise not a
ci.yml live input, and it is not NodeWaypoint-sensitive on a pull request either
(see [NodeWaypoint relevance](#nodewaypoint-relevance)); the dedicated live
workflows exercise it on every push to `main`.
Non-PR events, empty or unavailable diffs, and
edits to `GATE_CONTROLLER_PATHS` (`pr_ci_plan.py`, `live_suite_path_filter.py`)
force every gated suite on. Missing/invalid planner outputs fail closed to
`true` in `CI Plan`. Non-mesh-plugin-only, admin-only, Dockerfile, and dedicated
ambient-host-UDP/k8s-live paths do not schedule these three jobs.
Authoritative sidecar and multicluster datapath coverage rides the dedicated
`mesh-e2e-sidecar-live.yml` and `multicluster-federation-live.yml` workflows
(path-filtered on PRs, fail-closed on `merge_group` / every `main` push).
PRs outside those curated path sets skip the downstream job before GitHub
allocates a runner. Pushes to `main`, manual
`workflow_dispatch` runs (the Secret Backends and PKCS#11 SoftHSM jobs use the
same event guard as the other path-gated Helm/eBPF/secrets/PKCS jobs), empty or
unavailable diffs, unclassifiable/unsafe changed paths, a missing or non-`true`
`paths_classifiable` handshake from an old trusted-base planner, and edits to
the gate-controller scripts force all of these gates on. Shared compile-graph
inputs (`Cargo.toml`/`Cargo.lock`, `vendor/`, `build.rs` and the `build/`
modules it includes, `proto/`, `rust-toolchain.toml`, `.cargo/`,
`.github/workflows/ci.yml`, and the `setup-rust-ci` / `setup-sccache` /
`setup-fast-linker` actions) also schedule
the Secret Backends and PKCS#11 jobs. Rust formatting and the integration-shard
coverage contract also run as named steps in `CI Plan`, avoiding two additional
runner allocations.

In its kind cluster the `Helm Chart` job also installs the `charts/ferrum-gateway`
file-mode example (`examples/file-values.yaml`) with the CI image, waits for the
readiness probe, and reads `/health` through the admin port, so probe, mount and
securityContext regressions fail CI rather than a user's install.

The `Helm Chart` job additionally runs the trusted node-agent/ambient chart
runtime lint (`.github/scripts/check_node_agent_chart_runtime.py`, issue #3615)
after proving the working-tree `.github/actions/setup-kubernetes-tools` matches
the trusted revision and installing that pinned Helm binary. The proof runs
before `uses:` can execute the action: the workflow takes a `git archive`
tarball of the action directory at the trusted revision (the pull request base,
the merge-group base, or the checkout itself on `push`/`workflow_dispatch`)
while `PATH` is still the pristine runner one, and
`.github/scripts/verify_trusted_local_action.py` decides regular-file,
no-symlink, mode, byte-content, no-extra-file, and ancestor-directory
constraints entirely from that manifest, spawning no process of its own.
Anything it cannot answer fails closed.

The comparison is byte-identical (apart from external action pins, which the
trusted pin rotation check governs), and nothing else is admitted. Issue
#3904's one-way move of `.github/actions/setup-kubernetes-tools` to the PR
#3910 cached-installer tree is spent: that tree is the trusted base, and the
predecessor and destination constants are gone from the checker. An installer
edit therefore has to match the trusted tree, which makes it reviewed
direct-to-`main` policy work.

Keeping the proof in Python rather than inline shell also keeps `helm-chart`
free of the opaque-inline-shell and Cross surfaces that `Trusted Cross Build
Policy` freezes per job.

Live labs that compile the same default-feature `cargo build --profile pr-build
--bin ferrum-edge` graph share the Swatinem rust-cache key `ci-live-pr-build`
(`gateway-api-conformance.yml`, `mesh-e2e-sidecar-live.yml`,
`multicluster-federation-live.yml`, and `multicluster-poller-partition-live.yml`).
Lanes whose cache-affecting inputs differ keep private keys: CNI additionally
links `ferrum-cni` (`ci-cni-lifecycle-live`), NodeWaypoint rebuilds with
`--features cloud-secrets,ebpf` plus a nightly bpfel toolchain
(`ci-node-waypoint-ebpf-live`). Ambient Host UDP instead restores the
debug-profile lib/functional dependencies from the `ci-debug` lane that Unit
Tests produces on main, like Netns and Two-Cluster (see "Ambient host-UDP
live build" below). Kind, kubectl, and Helm downloads used by those labs
are restored inside
`.github/actions/setup-kubernetes-tools` under an exact key of pinned
versions/checksums, install subset, and runner OS/arch; checksums are verified
after both restore and download. `ci.yml` has no deploy-only mesh smoke jobs:
each dedicated full live suite performs the same SPIRE/workload rollout and
then continues into traffic probes and fail-closed live assertions. Independent
workflows start concurrently and do not poll each other for executables. No
main-push job produces `ci-live-pr-build` (a saved `pr-build` archive would
cost 1-2 GB of the 10 GB quota), so today every live lab compiles cold; the key
only keeps the four labs on one lane should a producer be added.

On pull requests and merge groups the checker is extracted from the base revision when
one exists, then self-tested and executed against the proposed chart tree. That
prevents the step from executing a checker replaced by the same pull request and
prevents a PR-modified local installer from substituting a fake `helm` renderer
for the authoritative scan; the workflow wiring remains a reviewed pull request
surface and the required aggregate checks its expected shape. `FERRUM_TRUSTED_HELM`
pins the scan to the installer output so a later `PATH` prepend cannot swap the
renderer, and the checker rejects a `helm` path that is a symlink, is not a
regular file, or is not executable. A separate, clearly non-authoritative step
then exercises the proposed in-tree checker (self-test + scan) so syntax/render
behavior at the PR head is hosted-validated before merge without becoming the
security authority — without it, a checker change would get no hosted execution
at all on its own pull request. The
checker rejects Docker/containerd/CRI-O socket mounts, a `runtime.sock` host
path, or a true/dynamic `privileged` assignment. The scan walks every regular,
non-symlink chart template, values file, example values file, and chart fragment
rather than trusting a fixed pair of workload filenames. It also invokes Helm
and scans the default, node-agent/ambient-enabled, and example-values rendered
manifests (YAML/YML/JSON, including nested example paths), so helper expansion
or a path assembled by a Helm expression cannot hide dangerous workload output
from the gate.

It lives in `Helm Chart` rather than in `CI Plan` or a new standalone job for
two reasons. First, `Trusted Cross Build Policy` freezes the per-job digest of
every Cross-sensitive `ci.yml` job — `ci-plan` and `test` are both
Cross-sensitive — and compares the `test` aggregate byte for byte, so a pull
request cannot add a step to either. Second, `Helm Chart` is already an enforced
gate: it is a `needs` of the required `Tests` aggregate and is asserted there by
`require_planned_gate "Helm chart"`, which makes the lint blocking today with no
branch-protection change and no new required check. Its `run_helm` path gate
fires on `^charts/`, a strict superset of the `charts/**` tree the checker
scans, so a pull request that skips the job cannot contain a violation for it to
find. The required `Tests` aggregate runs the first-party
Markdown link checker through its CI contract verifier
(`.github/scripts/check_markdown_links.py`), including in light mode, so
docs-only PRs still validate relative file targets and GitHub heading slugs.

Both live-datapath suites validate their emitted `live-assertions.json`, but by
different mechanisms, because the trusted ARM64 Cross build policy freezes each
workflow's existing Cross-sensitive executable/configuration surfaces.

`mesh-e2e-sidecar-live.yml` validates in-workflow inside its live job via
`conformance::live_contract::live_contract_artifact_gate` (a cargo test).

`multicluster-federation-live.yml` cannot do that: adding a cargo step to its
live job, or editing that job at all, changes the per-job digest the trusted
policy compares and is rejected by `Trusted Cross Build Policy`. Its live job is
therefore byte-identical to `main`, and validation happens in the separate
`gate` job — the same job that publishes the required
`Multicluster Federation Live` check. That job carries no toolchain and no
build: it downloads the pinned `multicluster-federation-results` artifact with a
full-SHA-pinned `actions/download-artifact` and runs
`.github/scripts/validate_live_assertions.py` (standard library only), which
fails closed on a missing or non-regular artifact, malformed JSON, a wrong
schema version, suite, `github.sha` commit, or
`kind-spire-multicluster-federation` platform profile, an invalid, future, or
more-than-six-hour-old timestamp, duplicate assertion ids, a missing or extra
required `multicluster.*` id, or any required assertion whose status is not
`pass`. An irrelevant pull request skips the download entirely — the artifact
steps run only after the aggregate step positively establishes that a relevant
live run succeeded.

Three layers therefore have to agree, and hosted CI fails if they drift:

1. The fixture's own fail-closed
   `ferrum_live_assertions_require_all_passed` call over the run.sh-local
   `REQUIRED_LIVE_ASSERTIONS` array.
2. The `gate` job's explicit `--require` id list.
3. The enforced, non-`live_deferred` `multicluster-federation` rows of
   `tests/conformance/ga_contract.yaml`.

`tests/conformance/live_contract.rs` asserts set equality between (1) and (3)
and between (2) and (3); `.github/scripts/verify_required_ci.py` independently
pins the gate's download action, its exactness flags, its `validate`-gated
steps, and the same id set, and runs the validator's own self-tests (which
prove each rejection dimension) in the `Tests` aggregate.

In full mode, the `Tests` aggregate waits for the planner/format checks, test
shards, lint, dependency audit, vendored patch regressions,
planner-gated Secret Backends / PKCS#11 / Helm gates, per-suite eBPF
kernel / netns-capture / two-cluster live gates, Fuzz Smoke, Standalone Cargo
Workspaces, and the platform build gate. When the planner marks `run_secrets_backends` or
`run_pkcs11` false, the aggregate accepts a skipped Secret Backends or PKCS#11
job; when the planner marks either true, that job must succeed. In light mode
it requires successful planning and CI Policy with `verified=true`, and accepts
the planned heavy jobs as skipped. Pushes to `main` validate the
commit and may produce a CI image artifact; they do not publish production
binaries, GitHub Releases, or registry tags. Production publication belongs to
`release-dispatch.yml` and the version-tag `release.yml` workflow.

Branch protection must require ten independent PR **and** merge-queue checks:
the unchanged `Tests` aggregate from `ci.yml`, `Merge Coverage` from
`coverage.yml`, `Gateway API Conformance` from `gateway-api-conformance.yml`,
`Mesh E2E Sidecar Live` from `mesh-e2e-sidecar-live.yml`,
`Mesh E2E ServiceWaypoint Live` from `mesh-e2e-service-waypoint-live.yml`,
`Multicluster Federation Live` from `multicluster-federation-live.yml`,
`Multicluster Poller Partition Live` from
`multicluster-poller-partition-live.yml`,
`Ambient Host UDP Live` from `ambient-host-udp-live.yml`,
`FIPS Build & Test` from `fips-build.yml`, and
`Trusted Cross Build Policy` from `cross-build-policy.yml`. Each dedicated
workflow triggers on every pull request and on `merge_group`, and fails closed
on planning or validation failures. They are required directly rather than
mirrored by runner-holding polling jobs in `ci.yml`. See
[Required checks and merge queue](#required-checks-and-merge-queue) for the
operator contract and queue SHA semantics.

`cross-build-policy.yml` runs under `pull_request_target`, so it always
executes the default branch's copy. Ordinary pull requests must not modify the
trusted verifier or its workflow; such maintenance requires an explicit
branch-protection bypass.
Merge-group mode reuses the same check name while validating the synthesized
queue commit with read-only permissions.

CI uses
`concurrency.group: ci-publish-${{ github.event_name }}-${{ github.event.pull_request.number || github.event.merge_group.head_sha || github.ref }}`
with `cancel-in-progress: ${{ github.event_name != 'push' }}`, so a newer push
to the same PR or the same merge-group head cancels the older run without
cancelling unrelated lanes, while `main` pushes are never cancelled (see
[Main-push concurrency](#main-push-concurrency)). CI on `main` cannot publish
or retract production registry tags. Investigate a failed or cancelled
validation at its exact SHA before any justified retry. Production release
recovery is separate: inspect the version-tag release workflow and its artifacts;
a main-CI rerun cannot finish a version release.

### Lost runners on snapshot-root hosts

GitHub serves `ubuntu-26.04` from more than one kind of host. On the ones in
AWS, `/` is `/dev/mapper/cow-root`, a persistent device-mapper snapshot with
4 KiB chunks. The first write to each chunk makes the kernel allocate memory for
a new snapshot exception. A swap file made with `fallocate` has no written
blocks, so its first swap-outs need new kernel memory exactly when there is none
left. The whole host stalls, runner agent included, and the job ends about 55
minutes later as "The hosted runner lost communication with the server", or as
`cancelled` when its own time limit comes first. There is no job log. The compile
does not have to be too large for the host for this to happen.

`.github/scripts/prewrite_snapshot_swap.sh` therefore fills every active swap file
that sits on a snapshot device with zeros and enables it again. Later writes to
those chunks are plain redirects. This takes about a minute for 12 GiB on those
hosts and does nothing on the others. The snapshot store has room for it: it holds
220.7 GiB for a 148.9 GiB root device and a chunk takes space only at its first
write, so the filesystem always fills up first.

The script runs as the first step of `setup-fast-linker`. The trusted build policy
freezes `setup-rust-ci`, and `setup-rust-ci` runs `setup-fast-linker` before every
compile. `Lint` adds its swap file after the action, so its swap step calls the
script itself. **A job that adds a swap file after `setup-rust-ci`, or without it,
must run the script after `swapon`.** These jobs do not do that yet:

- `fuzz-smoke`, the two swap-using jobs of `fips-build.yml` and
  `build-release-arm64-cross`. The build policy pins the text
  of most of them.
- The on-demand profile workflows for H1, H2, UDP and pool internals.

Evidence (2026-12-22, two AWS hosts, a program that allocates 20 GiB on the
16 GB host, the swap layouts tried in this order on each):

| Swap layout | Result |
|---|---|
| 12 GiB file, written out | both hosts finished, about 8 GB paged out |
| 12 GiB file, written out, plus the image's 3 GiB zram swap | both hosts finished, about 10 GB paged out |
| 12 GiB file from `fallocate` | both hosts stopped answering when paging began |

Of the 12 jobs lost between 2026-12-15 and 2026-12-22, nine needed two or three
seconds for `Set up job`. So did 16 of 19 passing `Unit Tests (lib)` jobs on AWS
hosts, and none of 77 on Azure hosts.

To tell the host kind from a job log, read `Cloud:` in the `Hosted Compute Agent`
group at the top. A stall on an Azure host has another cause: look at
`MemAvailable` and swap traffic in the compile samples first.

### Jobs

#### 1. CI Plan Static Checks

**Runs**: `ubuntu-26.04`

Checks Rust formatting and integration-shard declarations on full-mode pull
requests and pushes to `main`:

```bash
cargo fmt --all -- --check
# src/main.rs include!s src/gateway_entry.rs, which cargo fmt never visits:
rustfmt --edition 2024 --check src/gateway_entry.rs
# Also diffs tests/integration/*.rs against integration::<module> filters in ci.yml.
```

The expensive policy self-tests and repository scan run in independent
`CI Policy`, not in these serial planning steps. Its complete job, trust
extraction, aggregate wiring, and failure paths are covered by
`.github/scripts/test_ci_policy_parallel.py`, invoked by `verify_required_ci.py`
in `Tests`. The contract tests share that checker's PR-mutable trust tier;
the base-owned `Trusted Cross Build Policy` remains the admission authority.

**Failures**:
- Indicate formatting drift
- Indicate a missing or stale integration shard filter
- Must be fixed before merging

#### 2. Test Jobs

**Runs**: `ubuntu-26.04`

Runs the required test matrix in parallel for full-mode pull requests and
pushes to `main`. The commands below are grouped by job, not run as one
sequential shell script:

```bash
# test-unit: a five-shard matrix (lib / core / plugins-a / plugins-b /
# gateway-core). The former 642k-line `unit_tests` crate is four targets
# compiled in parallel: `unit_tests` (config, admin, tls, identity, secrets,
# cli, ...), `unit_plugins_a_tests` (plugin test files a–j),
# `unit_plugins_b_tests` (k–z), and `unit_gateway_core_tests`; the `lib`
# shard compiles the inline `#[cfg(test)]` harness alone and runs it plus the
# kTLS live-kernel proof. Each shard precompiles its target in one Cargo
# invocation before running anything, so a runner loss cannot land between a
# compile and a run. The plugins-b shard hosts the four-test plugin-hardening
# exact gate. Per-shard passing floors live in run_unit_ci.py.
cargo test $UNIT_PRECOMPILE_TARGETS --no-run      # "--lib" on lib, "--test <target>" elsewhere
cargo test --lib                                   # lib shard
FERRUM_KTLS_LIVE_REQUIRED=1 cargo test --lib -- --ignored --test-threads=1 \
  proxy::ktls_live_kernel_tests                    # lib shard
cargo test --test "$UNIT_TARGET"                   # every other shard

# test-acme (path-gated: src/tls/, tests/acme_dns01/, tests/unit/tls/, build
# graph): the optional feature compiles the library a second time, so it has
# its own job instead of extending the Unit Tests critical path. The library
# test harness compiles alone first: in one Cargo invocation with the plain
# library that acme_dns01_tests links, the two whole-crate rustc runs overlap
# (about 23 GB on the 16 GB runner) and have cost the hosted runner.
cargo test --features acme --lib --no-run
cargo test --features acme --lib --test acme_dns01_tests --no-run
cargo test --features acme --lib tls::acme::client::tests
cargo test --features acme --test acme_dns01_tests
cargo test --features acme --lib tls::acme_renewal_resume_tests

# test-pkcs11-softhsm: compile both libtest binaries before either filtered
# invocation (one Cargo invocation each, for the same reason as test-acme),
# then exercise the signer and certificate-pairing contracts.
cargo test --features pkcs11 --lib --no-run
cargo test --features pkcs11 --test unit_tests --no-run
cargo test --features pkcs11 --lib \
  tls::pkcs11::tests::signer_loads_configured_token_and_signs -- --ignored
cargo test --features pkcs11 --test unit_tests tls::pkcs11 \
  -- --include-ignored --test-threads=1

# test-integration-{admin-platform,mesh-protocols}
cargo nextest run --archive-file integration-tests-*.tar.zst \
  --workspace-remap . \
  --no-fail-fast \
  <shard filters>

# test-integration-conditional-live-stores (POSTGRES_URL, MYSQL_URL and
# MONGO_URL must point at the containers the shard starts)
cargo nextest run --archive-file integration-tests-*.tar.zst \
  --workspace-remap . \
  --no-fail-fast \
  --run-ignored=all -j 1 \
  integration::admin_conditional_write_tests::postgres_conditional_restore_checks_state_and_lease_in_transaction \
  integration::admin_conditional_write_tests::mysql_conditional_restore_checks_state_and_lease_in_transaction \
  integration::admin_conditional_write_tests::mongo_replica_set_conditional_restore_checks_state_and_lease_in_transaction

# build-test-artifacts (one job/cache; compiles and archives only the targets
# needed by active downstream consumers, or both on push to main / dispatch).
# The test build also produces target/debug/ferrum-edge and ferrum-cni;
# see "Test artifact producer: one test-feature build".
cargo test --no-run --test integration_tests --test functional_tests   # both needed
# or: cargo test --no-run --test integration_tests                     # integration/vendor only
# or: cargo test --no-run --test functional_tests                      # functional/Redis only
# or: cargo test --no-run --test k8s_istio_status_cas_live             # Helm-only (same ci-debug feature set)
cargo nextest archive --test integration_tests ...                     # when integration/vendor needed
cargo nextest archive --test functional_tests ...                      # when functional/Redis needed

# test-functional-{application,protocols-a,protocols-b,data-plane,data-plane-runtime}
# Pass the shard's `filters:` entries as positional filter args (and `-j 1` for
# the serialized `data_services: true` shards).
cargo nextest run --archive-file functional-tests-*.tar.zst \
  --workspace-remap . \
  --run-ignored=all \
  --no-fail-fast \
  -E 'not test(/test_scale_perf_30k_proxies/) and not test(/test_load_stress_10k_proxies/) and not test(/test_scale_reload_under_load/)' \
  <shard-filters...>
```

Every Unit Tests shard and every Integration Tests shard ends with **Check the
test run left the checkout clean** (issue #5706), a step in the existing job
rather than a new lane. After the suite, `git status --porcelain
--untracked-files=all` must be empty (an integration shard excludes only its
downloaded nextest archive), and the gateway's working-directory TLS store
`./ferrum-managed-tls` — ignored by `.gitignore` — must not exist. Build output
stays in the ignored `target/` and `.cache/` trees. The step prints file names
only, never contents, because a leaked store can hold private keys. Tests keep
runtime state in temporary directories: only the `ferrum-edge` binary resolves
an unconfigured `FERRUM_TLS_MANAGED_STORE_PATH` to `./ferrum-managed-tls`; any
other process linking the library (every Rust test harness) gets a private
per-process temp directory, and `TestGateway` gives each spawned gateway a store
inside its own temp dir.

The ACME DNS hook tests live unchanged in `tests/acme_dns01/mod.rs`, explicitly
registered as `acme_dns01_tests` with `required-features = ["acme"]`. The default
suite still discovers every default-feature external test; the optional pass
builds the inline library and the two-test DNS executable without rebuilding
`unit_tests` with ACME. Other ACME store/challenge/lease tests stay in their
existing default targets, and inline ACME/renewal coverage remains in the lib
binary. The Unix-only hook fixture and its real-process delays are unchanged.

In CI, each default and ACME command above appears literally in its workflow
step, wrapped by `/usr/bin/time` with explicit format/output options and piped
through `tee` under `set -euo pipefail`. Cargo and log-write failures stop the
step before reporting, even when the other pipeline command succeeds. Python
never launches Cargo: `.github/scripts/run_unit_ci.py` reads the phase log and
GNU time output after the pipeline succeeds. It requires the complete unfiltered
default suites (passing floors: 5,880 inline tests on the `lib` shard; 3,600
`core`, 4,000 `plugins-a`, 4,000 `plugins-b`, and 4,600 `gateway-core`
external tests) and all 20 outbound, 2 DNS hook, and 16 renewal regression
names from main run `34018271780`. Additional tests are allowed; missing/renamed required ACME
tests, zero matches, ignored ACME tests, unexpected filtering of a whole target,
and failed commands fail closed. Default inline opt-in/ignored tests remain
allowed; the separate kTLS proof retains its own three-test gate.
`verify_required_ci.py` runs the selection and workflow/manifest mutation tests
in `test_unit_ci.py`, including missing/failed telemetry and literal shell
fixtures proving command and `tee` failure propagation. Neither the reporter
nor its tests changes scheduling, required aggregate dependencies, memory limits,
or release-SHA proof.

Each phase streams its Cargo output; successful phases write a step summary
with wall time (including Cargo), libtest counts/execution time, and GNU time
maximum child RSS. GNU time sees only processes Cargo waits for, and library
compiles that the sccache server runs fall outside it, so each precompile phase
also runs a 5 s procfs sampler
(`<phase>.samples.jsonl`: per-compiler RSS and swap by crate name, runner
`MemAvailable`, `SwapFree` and swap traffic). Detailed phase logs, samples and
GNU time reports remain under `$RUNNER_TEMP/unit-ci/`. Missing/malformed timing
or nonzero child status fails validation. Compare precompile/execution
measurements only on the exact pushed-head CI run and
include cache restoration evidence. Measure `Tests` aggregate latency from the
Actions run's `created_at` to the `Tests` job's `completed_at`, so queueing and
other required lanes remain visible without changing the aggregate job.

For reference, main run `34018271780` at
`aa251c3326c8d237e46bf8b7346861cec6c7aaf4` (before the unit suite was split
into shards, issue #4669) measured Unit Tests **41m49s**, default precompile
**13m33s**, external execution **542.60s** (**9m04s** step), ACME precompile
**17m11s**, and `Tests` aggregate latency **64m14s**.

The kTLS step is a **live-kernel** gate, not a unit test: it drives a real
rustls TLS 1.2 ChaCha20-Poly1305 client through `try_ktls_accept`, installs
kernel TLS keys on the runner's own kernel with `setsockopt(SOL_TLS, ...)`,
relays application bytes through `splice(2)`, and asserts the TLS close
handshake (authenticated `close_notify` → clean EOF, bare FIN → truncation,
backend EOF → reciprocal alert, unauthenticated record → attributed failure)
plus the unlimited ChaCha confidentiality posture the handoff hands to the
relay (`u64::MAX`, no guard, no pinned receive window). The same first test
also proves an AES-GCM-only offer is refused with the socket still pristine
before any install. Those assertions are folded into the first test rather
than added as a fourth, because the step's expected pass count of three is
part of the gate. It lives in the `lib` shard of `test-unit` because that job
is the `Unit and inline lib` gate of the required `Tests` aggregate (which
requires success whenever `run_rust` is true), so the live path is blocking
without touching the byte-frozen aggregate wiring. `FERRUM_KTLS_LIVE_REQUIRED=1` turns an
unavailable ChaCha20-Poly1305 kernel capability into a failure rather than a
skip, and the step additionally fails on any `SKIP:` line or on a pass count
other than three, so a green check cannot mean "the live path did not run". A
capability failure prints every cipher's probe verdict *with its install
`errno`*, because a bare `chacha20=false` cannot distinguish a kernel without
the cipher from a gateway-side `tls12_crypto_info` layout error. See
[tcp_udp_proxy.md](tcp_udp_proxy.md#hosted-live-kernel-coverage).

The excluded 30k scale variants (SQLite, PostgreSQL, and MongoDB) and the 10k
PostgreSQL load-stress test run weekly and on manual dispatch in the
`Scheduled Scaling Regression` workflow. Its matrix jobs have independent
failure signals and a five-hour timeout for the large provisioning and load
phases (issue #4136: read-your-write live apply makes every batch pay a
synchronous convergence cost). Each matrix job provisions the same 12 GiB
`/mnt/ferrum-swapfile` headroom as `ci.yml`, prebuilds `target/release/ferrum-edge`
and `functional_tests --no-run` before starting Docker database containers, and
runs the suite with `FERRUM_SKIP_GATEWAY_BUILD=1` so the harnesses never trigger
a nested fat-LTO rebuild or lose the hosted runner to compile-time memory
pressure (issue #4116). The 30k harness
does not count route-miss 404s from an in-flight config publication as routing
failures: it discards that partial 30-second window, proves end-to-end
convergence again, and permits one full-window restart. A second interrupted
window fails explicitly as convergence instability; non-404 failures and RPS
remain routing measurements. A red matrix, or a latest main
scaling-regression run that is not a completed success within eight days (the
daily `Scheduled Scaling Gate Freshness` workflow), upserts a `severity:high`
issue so the streak cannot stay silent. Weekly and daily publisher jobs
share `concurrency.group: scaling-gate-publisher` with `queue: max` and
`cancel-in-progress: false` so a newer publisher does not replace queued
work; they do not claim FIFO dispatch. The publisher always inspects the
newest `scaling-regression.yml` run on `main`, merging the API's
newest-first `schedule` and `workflow_dispatch` listings; every run must
come from this repository and this workflow path, so a manual run on `main`
can close the issue while a fork's pull-request run never counts. It treats the
current weekly `SCALING_JOB_RESULT` as authoritative only when
`GITHUB_RUN_ID` is that exact run. An older publisher derives the issue
from that latest run instead, so a stale success cannot close over a
newer red or in-progress run and a stale failure cannot reopen over a
newer fresh success. Close also refuses to mutate when the existing issue
body records a newer run id, or when that id cannot be parsed. Issue
discovery lists `state=all` issues created by `github-actions[bot]`,
sorted by `updated` descending, so ordinary `severity:high` history cannot
exhaust the pagination bound. Missing identity, malformed history, or API
failure keeps the issue open. Public issue reasons are truncated and
stripped of newlines and backticks before they are written.

**What it tests**:
- Unit tests in the four external targets (`unit_tests`,
  `unit_plugins_a_tests`, `unit_plugins_b_tests`, `unit_gateway_core_tests`)
- Inline `#[cfg(test)]` modules in `src/`
- Secret backend tests compile once with Vault/AWS/GCP/Azure enabled and use
  nextest `--no-fail-fast`. The planner schedules this job (`run_secrets_backends`)
  only when secret-provider sources, `tests/secrets_functional/` or the shared
  harness files it compiles in (`tests/scaffolding/`,
  `tests/common/gateway_harness.rs`, and the service-integration
  `host_ports.rs` / `container_retry.rs`), secret-resolution startup wiring (`src/main.rs`, `src/config/env_config.rs`), the feature-gated
  TLS secret-source resolver, nextest config, or shared compile-graph/controller
  inputs change; plugin-only and admin-only PRs skip it before runner allocation.
  Manual `workflow_dispatch` runs, pushes to
  `main`, and fail-closed planner cases still run it. The same job runs the
  `#[ignore]`d `startup_smoke` binary tests (gateway admin JWT secret behind
  the file, GCP, Vault and AWS suffixes; Azure stays fetch-level because its
  production startup authenticates through Entra ID) with
  `FERRUM_SECRETS_STARTUP_SMOKE_REQUIRED=1`, so a
  missing binary, fake or container fails instead of skipping, and then fails
  if the run recreated `./ferrum-managed-tls`. Service integration
  likewise runs Consul, LDAP, Kafka, MySQL, OIDC, OAuth2 introspection, and
  ClickHouse in one independently reported invocation.
- PKCS#11 SoftHSM smoke (`run_pkcs11`) compiles the `pkcs11` feature graph and
  runs the token signer plus certificate-pairing tests against SoftHSM. The
  planner schedules it for `src/tls/pkcs11.rs`, the TLS load/backend/source/reload
  paths those tests call, the feature-gated config and TLS inventory surfaces,
  `tests/unit/tls` PKCS modules, and the same shared compile-graph inputs;
  sibling ACME/FIPS TLS unit files do not schedule it.
- Integration tests split across three shards. `admin-platform` and
  `mesh-protocols` run the prebuilt `integration_tests` nextest archive with a
  visible list of `integration::<file_module>` positional filters that nextest
  ORs together, and are in-process (no gateway binary, no services).
  `conditional-live-stores` runs the same archive with
  `--run-ignored=all -j 1` and three exact filters, the PostgreSQL, MySQL and
  MongoDB-replica-set conditional-restore tests, against containers it starts
  first (`POSTGRES_URL`, `MYSQL_URL` and `MONGO_URL` are required). Each
  shard's test step has a 30-minute cap, separate from fixture setup time.
- The `CI Plan` job diffs `ls tests/integration/*.rs` against the union of
  declared shard filters in `ci.yml`. Adding a new `mod foo_tests` without
  wiring it into a shard fails this silent-skip guard.
- Functional tests split across five shards (`application`, `protocols-a`,
  `protocols-b`, `data-plane`, `data-plane-runtime`). `build-test-artifacts`
  compiles only the test targets required by active downstream consumers in one
  Cargo invocation (both `integration_tests` and `functional_tests` when both
  lanes are active or on `push` to `main`/`workflow_dispatch`, which also
  builds the gateway and CNI binaries), then packages only the needed nextest
  archives in the same job/cache. Each
  functional shard downloads the existing OS/architecture-keyed artifacts with
  `FERRUM_SKIP_GATEWAY_BUILD=1`. The two data-plane shards (`data_services:
  true`) remain serialized with `nextest_jobs: 1` and are the only shards that
  start the Redis/MongoDB/PostgreSQL/MySQL containers; each runner owns its own
  set. `data-plane` isolates `functional_admin_crud_resources_test` alone while
  `data-plane-runtime` runs the remaining database-backed modules (see
  [ci_pr_validation_review_2026_09_24.md](ci_pr_validation_review_2026_09_24.md)
  for the original two-shard split history).

**Output**:
- Test pass/fail status
- Failures block PR merges through the `Tests` aggregate and make a `main`
  commit ineligible for release

#### 3. Lint Job

**Runs**: `ubuntu-26.04` (`timeout-minutes: 45`)

Enforces code quality. Before running Clippy, the job adds a best-effort
12 GiB `/mnt/ferrum-swapfile` for paging headroom (continuing with a warning
on image swap if allocation fails), prepared for
[snapshot-root hosts](#lost-runners-on-snapshot-root-hosts). Clippy omits DWARF (`profile.test.debug=0`
and `profile.dev.debug=0`) and compiles with a single job (`CARGO_BUILD_JOBS=1`)
so large integration targets stay within hosted-runner memory: even two
parallel jobs could overlap two large integration-target clippy processes on
a cold cache and starve the runner, so one job removes that overlap at the
cost of wall clock, not coverage:

```bash
cargo clippy \
  --config profile.test.debug=0 \
  --config profile.dev.debug=0 \
  --all-targets -- -D warnings
```

**What it checks**:
- Code style and idioms (clippy)

**Failures**:
- Indicate quality issues
- Must be fixed before merging

#### 4. eBPF Build Job

**Runs**: `ubuntu-26.04`

The planner schedules this job on PRs only when files under `ebpf/` changed, so
unrelated PRs consume no runner; pushes to `main` and manual runs force it on.
The job installs stable and nightly Rust toolchains plus the repository-pinned,
SHA-256-verified upstream `bpf-linker` static release, uses
nightly to build `ferrum-ebpf`, uses stable to run
`cargo test -p ferrum-ebpf-common`, and uploads the compiled `ebpf-programs`
artifact with 14-day retention. If this job is edited, preserve the intent that
the shared-types test runs on stable Rust.

#### 4b. eBPF / netns / two-cluster live jobs (`ci.yml`)

**Runs**: `ubuntu-26.04` (privileged), only when `CI Plan` marks the matching
gate `true`

Each job has its own fail-closed planner output, and the `Tests` aggregate
enforces each with `require_planned_gate` against that job's own output:

| Job | Planner output | Distinctive surfaces |
|---|---|---|
| `ebpf-live` | `run_ebpf_kernel_live` | `ebpf/`, `src/ebpf/`, `src/capture/`, `src/proxy/mod.rs`, `src/socket_opts.rs`, `src/modes/node_agent.rs`, `setup-bpf-linker` |
| `netns-capture-live` | `run_netns_capture_live` | netns/UDP/TPROXY/SO_ORIGINAL_DST producers, `src/capture/`, HBONE pool/proxy, mesh runtime, MeshSubscribe (`src/grpc/mesh_*`, `auth.rs`, `cp_server.rs`, `dp_client.rs`), backend dispatch/TCP relay, routing/service discovery, mesh policy, identity, TLS, `mesh_trust_registry`, source-capture functional tests |
| `two-cluster-mesh-live` | `run_two_cluster_live` | `src/modes/mesh/`, `src/identity/`, `src/tls/`, MeshSubscribe JWT/gRPC helpers (including `cp_server.rs`), backend dispatch/TCP relay, routing/service discovery, mesh policy, HBONE, east-west, `SO_ORIGINAL_DST`, `mesh_trust_registry`, `two_cluster_spire.sh` |

All three also schedule on shared compile/CI inputs (`Cargo.toml`/`Cargo.lock`,
`rust-toolchain.toml`, `.cargo/`, `vendor/`, `build.rs`, `.github/workflows/ci.yml`,
and the rust-ci/sccache/fast-linker actions). `tests/functional/functional_mesh_mode_test.rs`
schedules netns-capture live and two-cluster live only; kernel live does not
run from that file because `ebpf-live` executes `ebpf::loader::live_kernel_tests`.
Empty diffs, non-PR/`main`/manual events, and planner controller edits force
every gate on. The dedicated `ambient-host-udp-live.yml` and
`node-waypoint-ebpf-live.yml` workflows decide relevance with their own
trusted-base classifiers; they are not part of these three `ci.yml` jobs.

#### 5. NodeWaypoint eBPF Live Datapath Workflow

**Runs**: `ubuntu-26.04`

The workflow triggers unconditionally on `workflow_dispatch`, `pull_request`,
`merge_group` (`checks_requested`), and `push` to `main`, with **no
workflow-level `paths:`** filter (issue #3908) — a queue entry is a combined
commit, so relevance has to be re-evaluated there, and a `paths:` list supplied
by the pull request could exclude the very change that broke the datapath.

Relevance is decided entirely by the trusted-base `production-dockerfile-plan`
job. On a pull request `node-waypoint-ebpf-live` runs only on NodeWaypoint-owned
paths: `ebpf/`, `src/ebpf/`, `src/capture/`, the `src/proxy/node_waypoint_`
prefix, `tests/k8s/node_waypoint_ebpf_live/`, and the workflow with its
Dockerfiles and local composite actions. Broad mesh surfaces
(`src/modes/mesh/`, `src/plugins/mesh/`, `src/k8s_controller/`,
`charts/ferrum-mesh/`, the HBONE/mesh TCP proxy files) are validated on the
push to `main` instead. See "NodeWaypoint relevance" above. The expensive
Kind/eBPF job is
gated by `node_waypoint_relevant` from that planner:
`if: ${{ !cancelled() &&
needs.production-dockerfile-plan.outputs.node_waypoint_relevant != 'false' }}`.
Unrelated production-image-only paths skip the live cluster; planner failure,
a missing trusted copy, an unknown path, or a blank/malformed verdict cannot
skip it. Cancellation stops the expensive job so the latest PR run can start.
The `NodeWaypoint eBPF Live` aggregate (`if: always()`) reports green
for proven irrelevance and fails closed otherwise, and is **not**
branch-protection-required.
It builds the normal runtime Docker image from the host-built binary, builds the
eBPF userspace binary with `FEATURES=cloud-secrets,ebpf`, builds the
`ferrum-ebpf` BPF ELF with nightly Rust, and packages the `:<tag>-ebpf` runtime
image from those cached host-built artifacts instead of recompiling inside
Docker. A separate production-Dockerfile smoke builds the ordinary `runtime`
target (which must omit `ip`) and the privileged `runtime-ebpf` target (which
must contain `ip`) **in parallel** through BuildKit. The ordinary target
uses its own public GHCR cache with a trusted-main writer; the eBPF target
anonymously imports Ambient's matching GHCR cache. Pull requests do not export
or save either cache.
Each job then checks a normalized
filesystem inventory for shells and package managers. A trusted-base path
planner reads a NUL-delimited `git diff --name-only --no-renames -z` listing and
skips the smoke when the diff cannot change those images; uncertain
classification runs the full gate. It then creates a disposable dual-stack kind cluster with two
workers, mounts bpffs in each kind node, loads both images into the cluster, and
installs the Istio policy CRDs. The runner must provide Docker and a Linux kernel
with cgroup v2 and kernel >= 5.7.

The harness renders the Helm chart to assert enabled eBPF topologies select the
`-ebpf` image, installs NodeWaypoint eBPF mode, checks
`ferrum_node_agent_capture_state`, collects `bpftool` program/link/map evidence,
checks the shared node-agent ↔ ambient pod registry plus per-pod in-netns ready
markers, and verifies every ambient proxy accepted a mesh slice with the live
workloads and policies before traffic starts. It then runs same-node and
cross-node source/destination pod traffic, requiring `src-a` Service ClusterIP
requests to succeed and `src-b` Service ClusterIP plus direct Pod-IP attempts to
be rejected by live `AuthorizationPolicy`. The dual-stack pass verifies IPv6 is
rejected before traffic is admitted until the end-to-end IPv6 NodeWaypoint path
is completed. The harness also emits
`target/node-waypoint-ebpf-live/live-assertions.json`, a machine-readable H2
evidence file using the shared live-assertion schema. These assertion IDs are
observational while NodeWaypoint remains Experimental; they are not part of the
release-blocking sidecar GA contract. The workflow uploads Kubernetes
diagnostics, mesh drift snapshots, pod-registry dumps, live assertions, and
`bpftool` evidence with 14-day retention.

#### 5a. Istio Status CAS Live Workflow

**Runs**: `ubuntu-26.04`

`istio-status-cas-live.yml` is a Kind/apiserver lane for issue #3838. It is
**not** a required live-suite check and is not wired into the `ci.yml` `Tests`
aggregate (that aggregate is Cross-frozen). It carries no workflow-level
`paths:` filter (issue #3908): it triggers on `workflow_dispatch`, every
`pull_request`, `merge_group` (`checks_requested`), and `push` to `main`, and a
`changes` job decides relevance from the base branch's copy of
`live_suite_path_filter.py` (`--suite istio-status-cas`). The `Istio Status CAS
Live` aggregate runs with `if: always()`: it fails when change detection fails
or returns a non-boolean verdict, reports green when relevance was proven
`false`, and otherwise reports the live job's result. The workflow uses the same
pinned `.github/actions/setup-kubernetes-tools` Kind/kubectl install as the other
Kind-capable jobs, applies the checked-in AuthorizationPolicy CRD fixture
(`tests/fixtures/k8s/istio_authorizationpolicy_status_crd.yaml`), and runs the
ignored `k8s_istio_status_cas_live` test binary with
`FERRUM_ISTIO_STATUS_CAS_LIVE=1`. That binary drives Ferrum's real
`IstioStatusWriter` plus a kube-rs competing status writer; it must observe a
resourceVersion conflict and keep both the foreign condition and
`FerrumAccepted`. In-process mock coverage remains in
`tests/integration/k8s_controller_istio_status_cas_tests.rs` and is not a
substitute for this lane.

#### 5b. Ambient Host-Network UDP Live-Kernel Workflow

**Runs**: `ubuntu-26.04`

`ambient-host-udp-live` triggers on **every** pull request and merge-group run —
it carries no top-level `paths:` filter, because a required check that can
disappear cannot be relied on. A `changes` job instead decides relevance from
the **base branch's** copy of `.github/scripts/live_suite_path_filter.py`, read
by pinned object id at one immutable trusted commit and executed under an
isolated interpreter, so a pull request can never widen its own suite patterns
to declare itself irrelevant. The live job runs only when that verdict is
`true`, and the `if: always()` final gate `Ambient Host UDP Live` reports on
every run: green when the suite passed or was legitimately irrelevant, red when
a relevant live job failed or was unexpectedly absent. Every checkout, parsing,
or classifier error fails closed.

The `changes` job is frozen byte-for-byte by
`LIVE_SUITE_RELEVANCE_CONTRACTS` in
`.github/scripts/verify_cross_build_policy.py`, together with the live job's
`needs`/`if` binding. The trusted-base verifier therefore rejects any pull
request that rewrites the Ambient gate's relevance logic, points it at
pull-request-supplied classifier code, severs the live job binding, or removes
the required workflow. This is the same fail-closed contract used by the other
required live-datapath gates.

The relevant surfaces are host-UDP capture, mesh UDP serving, capture plan
generators, Ambient mesh serving, the Ambient UDP lifecycle's production entry
points (`src/cli.rs` and `src/main.rs` for the `ambient-udp-preflight`
subcommand, and `src/modes/node_agent.rs` for the node-identity publication
every placement proof binds to), Helm mesh charts, the `Dockerfile` and its
runtime tool staging, the release publication workflow, the live fixture, and
related docs. When relevant, the job builds the lib and functional test binaries
(without running them as the invoking user), preflights `unshare` /
`iptables` / `ip6tables` / TPROXY primitives, then runs
`tests/k8s/ambient_host_udp_live/run.sh` as root inside an explicit hosted
disposable outer network + private mount namespace (`unshare --mount --net`,
#3804) with a fresh read-only sysfs view tied to the owned network namespace and
`FERRUM_LIVE_TESTS_REQUIRED=1`. The runner itself also creates a structurally
proven disposable outer netns for every ordinary root execution so ad-hoc runs
share the same ownership boundary. The fixture exercises the production
`ProxyHostUdpBackend` path: multi-veth dual-stack TPROXY delivery, original
destination recovery, ingress-ifindex attribution, transparent replies,
restart/cleanup ownership, and explicit negative cases. Skips under required
mode are hard failures. Bounded redacted diagnostics are uploaded with 14-day
retention.

A second required-gate job, **Ambient host-UDP production image contract**,
covers the boundary the live-kernel job structurally cannot. That job runs
prebuilt test binaries directly on the hosted runner, so it proves the RUNNER
has `ip`/`iptables`/`ip6tables` — not that the image the mesh chart selects
does. The Ambient UDP lifecycle drives generated `sh -c` iptables/ip6tables
scripts, so a chart that selected a distroless image would render a pod that
could not run the very backend the live gate validates, with CI still green.
The image job therefore:

1. builds `capture-tools-base` first (cheap: apt only), so a broken tool closure
   fails in about a minute instead of after the Rust and nightly eBPF builds;
2. builds the exact production target `runtime-ebpf-tools` — the `-ebpf-tools`
   tag the chart names — and proves inside the container that `/bin/sh`, `ip`,
   `iptables`, `ip6tables`, `iptables-save`, and `ip6tables-save` all execute,
   that `ferrum-edge version` runs, and that the BPF ELF is present (so the
   image really is a superset of `-ebpf`);
3. builds `runtime-ebpf` and proves from its normalized exported filesystem that
   it has **not** gained a shell, package manager, `iptables`, `ip6tables`, or
   `nft`, and has kept its staged `ip`. Without step 3 a later change could
   "satisfy" this contract by weakening the distroless variant instead.

Full containerized TPROXY execution is deliberately out of scope for this job:
the datapath needs privileged host-netns manipulation that the live-kernel job
already performs against the real kernel. The two jobs are complementary — the
live job proves the datapath, the image job proves the shipped runtime can
execute it — and the `Ambient Host UDP Live` gate requires both.

**Cache-budget policy.** GitHub Actions gives each repository a 10 GB cache
quota and evicts the least-recently used entries across every ref when that
budget is exhausted. PR-scoped BuildKit `type=gha` layers cannot be restored by
other PRs but still consume that quota and evict rust-cache entries, so the
Ambient recipes use target-specific GHCR registry caches instead. Relevant main pushes and main `workflow_dispatch` runs select
a writer job with `packages: write`; PRs, `merge_group`, and other dispatches
select a read-only reader with no registry login. Each selected recipe runs the
three required image targets (`capture-tools-base`, `runtime-ebpf-tools`,
`runtime-ebpf`) and their executable/distroless checks. The image aggregate
requires the selected recipe to succeed and the unused recipe to be skipped.
A cache miss builds cold; an export failure fails the writer. The dedicated
package must be public before anonymous imports can reuse it. Existing GHA
entries expire under LRU. See the registry migration section below.

The Fuzz lanes keep their own cache contract, not the Ambient registry cache:
PR #3918 first split the Fuzz Smoke lane's main-only save, and the 2026-11-09
property/sanitizer split that replaced it is described below.
The ordinary NodeWaypoint image uses its dedicated GHCR registry cache; the eBPF
image shares Ambient's registry cache. FIPS handoff is unchanged.

The shared `setup-rust-ci` action applies the same restore-only policy to the
Swatinem rust-cache: `save-if` is true only for the lane's designated producer
(`save: "true"`) when the event is neither `pull_request` nor `merge_group`,
`github.ref == 'refs/heads/main'`, and the head is not a fork. Pushes to `main`
(and a manual `workflow_dispatch` on `main`) refresh the per-`shared-key`
caches that every pull-request lane then restores; multi-gigabyte
PR-merge-ref-scoped entries would otherwise evict the default-branch entries
under the shared 10 GB quota. The known cost: re-runs of a pull request's
failed jobs do not restore a same-PR warm cache and compile from the `main`
baseline instead. The FIPS workflow's own
rust-cache producer/consumer sites keep their existing fork-only `save-if`
contract — that workflow's caching architecture is generation-pinned
separately (PR #3889).

**Rust-cache quota diet (#4643).** The shared `setup-rust-ci` action archives
Cargo downloads and target dependencies, without the sccache directory, and
defaults to restore-only.
The Unit core shard owns `ci-debug`, Lint owns `ci-lint`, and coverage's
`unit-core` shard (formerly `lib-unit`) owns `ci-coverage`. All three explicitly set
`cache-on-failure: "false"`: a failed setup/fetch/compile must not reserve an
incomplete immutable key that later exact-hit consumers cannot enrich.
This also forgoes saving when tests fail after compilation; no compile-complete
predicate is inferred. The separate FIPS producer/handoff contract is
unchanged.

The retired main-only `fuzz-smoke` lane archived the property **and** sanitizer
target trees in one entry. On 2026-11-09 that entry was 7.2 GB of the 10 GB
quota, and it alternated hit/miss in exact opposition with
`ci-standalone-cargo` on six consecutive main runs with identical keys: each
run paid either a cold fuzz build plus a 2.5-minute save or a 9–13-minute
colder Standalone Cargo job. A hit restored for ~3 minutes and still rebuilt the
`ferrum-edge` path dependency and every vendored patch crate, so the sanitizer
build gained ~3 minutes at most. The lane is now split: `fuzz-property-smoke`
caches only the property build at line-tables-only debuginfo (expected near the
~1 GB `ci-debug` entry), and the push-to-main sanitizer smoke caches only the
Cargo registry and git checkouts.
Restore-only benchmark and binary jobs do not create new cache producers.
Ambient and NodeWaypoint image caches use their separate GHCR contracts.

The [September 8 hosted audit](ci_throughput_2026-09-08.md) records a complete
seven-entry inventory of 5,785,469,165 bytes and primary-log exact restores in
Unit, Lint and Build Test Artifacts. It also records a 29m40s sanitizer stage
with zero compiler-cache hits despite an exact target-cache restore. Durable
retention and same-input compiler reuse remain acceptance requirements, not
assumptions.

To measure, capture this inventory before and after a subsequent `main`
push, then again after a PR run based on that push (retain the output with
the run IDs and head SHAs):

```bash
gh api --paginate 'repos/ferrum-edge/ferrum-edge/actions/caches?per_page=100' \
  --jq '.actions_caches[] | [.id, .ref, .key, .size_in_bytes, .created_at, .last_accessed_at] | @tsv'
```

Compare the **same entry IDs** across snapshots: entries created before the
later `main` push must still exist afterward and show `last_accessed_at` >
`created_at` after the PR restore. Sum `size_in_bytes` across all pages and
refs, including BuildKit caches, against the 10 GB repository quota; group
by lane to track measured compressed sizes over time. A
newly created replacement key is not survival evidence. Confirm `Restored
from cache key …` in Unit Tests, Lint, and Build Test Artifacts logs, and
record Unit Tests' precompile duration. No local execution can establish these
acceptance criteria (#4643 was closed on 2026-09-08).

#### 5c. CNI Install Lifecycle Live Workflow

**Runs**: `ubuntu-26.04`

`cni-lifecycle-live.yml` is the live install/uninstall recovery proof for issue
#3609. Logic lives in `tests/k8s/cni_lifecycle_live/run.sh`; the workflow stays
a thin launcher (checkout, build `ferrum-edge` + `ferrum-cni`, package the
runtime image, install pinned Kind/kubectl, run the harness, upload
diagnostics). It is **not** a required live-suite check.

It carries no workflow-level `paths:` filter (issue #3908): it triggers on
`workflow_dispatch`, every `pull_request`, `merge_group` (`checks_requested`),
and `push` to `main`, and a `changes` job decides relevance from the base
branch's copy of `live_suite_path_filter.py` (`--suite cni-lifecycle`). The
merge-group trigger is the point: a queue entry is a combined commit, so one
pull request renaming a chart value another one's CNI template consumes is
exactly the interaction a per-pull-request `paths:` filter could never catch.

The `cni-lifecycle` suite keeps the retired `paths:` cost envelope — chart
matches stay exact template/values files rather than the whole Helm tree — and
adds the classifier script itself plus the local composite actions the live job
executes (`package-ferrum-runtime-image`, `setup-kubernetes-tools`,
`setup-rust-ci`, and through it `setup-sccache` and `setup-fast-linker`). The
`CNI Lifecycle Live` aggregate runs with `if: always()`: it fails when change
detection fails or returns a non-boolean verdict, reports green when relevance
was proven `false`, and otherwise reports the live job's result.

#### 6. Performance Regression Job (`performance-regression.yml`)

**Runs**: `ubuntu-26.04`, once a day (`schedule`, 06:17 UTC) against the tip
of `main`, and on manual dispatch. It is not part of `ci.yml`, the `Tests`
aggregate, or any pull-request or main-push validation: the ci-release build,
the self-relative overhead benchmark, and the Criterion microbenchmarks are
deliberately out of band so they never sit on the PR or merge critical path.
A red daily run marks that `main` tip as performance-regressed for triage.
Immediately after checkout, the job always runs lightweight protocol-perf static
validation (no benchmarks): workflow verifier `--self-test`,
repository-contract verification, evaluator `--self-test`, and
`python3 -m py_compile` on
`tests/performance/multi_protocol/run_protocol_regression_scenarios.py`. Every
run then executes every benchmark. The job builds the gateway in
the `ci-release` profile, builds `tests/performance/backend_server`, starts both
services, and runs:

```bash
python3 tests/performance/ci_overhead_bench.py \
  --gateway-url http://127.0.0.1:8000/api/users \
  --backend-url http://127.0.0.1:3001/api/users \
  --gateway-health-url http://127.0.0.1:8000/health \
  --concurrency 50 \
  --duration 5 \
  --iterations 3 \
  --warmup 2 \
  --overhead-threshold 50 \
  --output tests/performance/ci_results/overhead_results.json
```

`--overhead-threshold 50` is a percentage threshold: the script fails when median gateway overhead across iterations exceeds 50%.

The job's `setup-rust-ci` step keeps shared key `ci-perf` and passes rust-cache
`workspaces` as `. -> target` plus `tests/performance/mesh -> target`. That
covers both the root `ci-release` gateway build and the standalone Criterion
crate under `tests/performance/mesh/` (own `Cargo.lock` / `target/`) without
replacing root coverage. `setup-rust-ci` exposes `workspaces` as an optional
pass-through to Swatinem/rust-cache; omitting it leaves rust-cache's default
`. -> target`, so other jobs keep root-only caching. Do not list only the mesh
workspace, and do not add unrelated workspaces, `cache-all-crates`, or extra
`cache-directories` here.

Swatinem/rust-cache hashes every non-empty `RUST*` and `CARGO*` variable into
its environment key, so the checksum-pinned installer uses the fixed
`${RUNNER_TEMP}/ferrum-sccache-bin/bin/sccache` path, recreated on every job
(#4643); a per-run path would make every lane unrestorable. As an extra guard
for its own lane, the `performance-regression` invocation also sets
`RUSTC_WRAPPER` and `CARGO_BUILD_RUSTC_WRAPPER` to empty values only on the
`setup-rust-ci` composite step. That step scope makes the nested rust-cache
action omit the runner-unique values while `setup-sccache` still publishes its
checksum-verified path through `FERRUM_SCCACHE_BIN`. Immediately after the
composite returns, the workflow copies that verified executable to the fixed
`${RUNNER_TEMP}/ferrum-performance-sccache/bin/sccache` path and republishes
both wrapper variables, so Cargo's own compiler identity is stable as well as
the rust-cache key. If the installer failed or its verified executable is no
longer available, the step clears both variables and the benchmarks continue
uncached. Do not move the initial empty values to job scope, which would
override the later activation and disable sccache for the builds whose reuse
this cache is intended to accelerate.

Hosted follow-ups that still need measured evidence before changing
measurement fidelity:

- sccache hit rates on the `ci-release` gateway build (thin LTO). Do not
  introduce a dedicated non-LTO perf profile until those stats are attached
  and budgets are re-baselined.

Every scheduled or manual run executes all four Criterion microbenchmarks (IP
restriction, WRR, RoundRobin, AI semantic-cache cleanup); the workflow has no
change classifier. The `verify_rr_selection_benchmark.py` and
`verify_wrr_selection_benchmark.py` `--self-test` helpers run on every job.

The WRR parallel-speedup floor stays at 1.10x for its mandatory
high-cardinality fixtures (32 and 129 targets), which genuinely scale. On
a miss, `verify_wrr_selection_benchmark.py` measures an independent-process
CPU control (median of five repeats) at the same thread count. If that
control also misses 1.10x, the runner is oversubscribed and the floor is
advisory (`::warning::`) rather than a required failure. If the control
clears 1.10x, a selection miss is still a hard failure. Its 4-target
small-cardinality fixture is measured but informational, because an Arc
strong-count hotspot dominates it.

The **RoundRobin** guard compares the complete 2-target selection workload
against an immutable baseline revision (issue #4708). A bare shared atomic is
not a representative scaling control for snapshot loads, reference counts and
selection together; their costs need not inflate proportionally on a busy
runner. The old 0.50 multiplier could reject unchanged selection code.

`run_rr_selection_comparison.sh` builds candidate and immutable baseline with
only the candidate benchmark harness overlaid. `performance-regression.yml`
passes the preceding commit (`HEAD^`) as the baseline on scheduled and manual
runs; another caller supplies its own base SHA. Both compilations use the same
deterministic runner-temporary source path and target directory, with the
runner-root Cargo configuration and toolchain. The completed binary is copied
immediately, then its newly created source worktree is moved aside; the next
revision gets a fresh checkout at that identical path. Existing temporary
comparison directories cause failure rather than being reused or deleted.

This controls a build-identity confound found in #4742: the standalone mesh
workspace depends on the root crate and patched crates outside its directory.
Cargo's stable source hash strips the workspace prefix only for paths beneath
that workspace. A random baseline directory therefore changes metadata for
those outside path dependencies, while the original candidate path stayed
fixed. Observed baseline artifacts had different library and executable hashes
despite identical source inputs. This explains an uncontrolled compiler input;
it does not by itself prove the cause of the measured performance disagreement.
See [Cargo's source identity implementation](https://doc.rust-lang.org/stable/nightly-rustc/src/cargo/core/source_id.rs.html#545-571).

The manual `RoundRobin Build Comparison` workflow runs the same script against
an explicit immutable ancestor SHA supplied through its `baseline` input. It
rejects malformed/non-ancestor revisions before installing build dependencies.
This supports a controlled comparison of the original failing source pair;
a same-source null comparison alone cannot rule out a real source regression.
Only lightweight evidence self-tests run automatically for relevant PRs/pushes.
The manual study uses one standard Ubuntu host, the same compiler-wrapper path,
and read-only repository permissions, and uploads data without executables.

The harness performs 50,000 operations per thread at one and eight threads.
Its timer starts before the worker-release barrier. Three baseline and three
candidate runs alternate order on the same hosted runner. At each thread count,
the gate fails if the lowest candidate 95% interval bound exceeds the highest
baseline bound by more than Criterion's default 1% noise threshold. This detects
a consistent regression in the same workload without assuming a relationship
to a different operation. The envelope is conservative, not a joint confidence
interval or proof of equivalence; noise can hide small regressions. Missing,
incomplete, non-finite, or invalid interval evidence fails.

The artifact includes exact source revisions, the shared harness hash, binary
hashes, checked source paths and package identities, compiler/Cargo versions,
CPU topology, compilation durations, run order, raw Criterion samples and intervals,
and `rr-comparison/comparison.json`. The temporary source checkouts and large
executables stay outside the artifact. The additional baseline compilation
cost is reported separately and must be assessed with hosted readiness time.

Throughput speedup remains descriptive. Its reciprocal,
`parallel_ns / (8 * serial_ns)`, is 1/8 for ideal eight-way scaling and 1 for
flat throughput. The bare shared-counter fixture remains available for manual
exploration but no longer determines the gate. WRR's separate contract is
unchanged.

**Failures**:
- Indicate a performance regression on the `main` tip
- Triage the day's merges and fix or revert; the check does not block merges

#### 7. Cross-Platform Build Jobs

PRs and main pushes use a Linux x86_64 `pr-build` verification binary, including
`cloud-secrets`. Merge groups also run `cargo check` for macOS x86_64/ARM64 and
a linked `pr-build` for Windows. No CI matrix cell uses the production profile.
The `main-linux-image` job reuses the tested dev-profile gateway and CNI
artifacts instead of compiling either a second time. Its downloadable
`ferrum-edge-ci-linux-amd64-<sha>` artifact expires after three days; load it with
`gunzip -c ferrum-edge-linux-amd64.tar.gz | docker load`. It is a validation
image, not a supported production distribution.

The independent `release.yml` matrix produces Linux x86_64/ARM64, macOS
x86_64/ARM64, and Windows x86_64 binaries with the production `release` profile.
Linux x86_64 uses the digest-pinned AlmaLinux 8.10 sysroot and isolated
`target/linux-gnu-sysroot` directory. The exact staged gateway and CNI bytes are
ABI-scanned, baseline-smoked, checksummed, and uploaded. ARM64 GNU binaries
remain in the isolated Cross job and are checked by
`verify-linux-gnu-abi-aarch64` and `linux-gnu-abi-release-gate`.

##### Trusted ARM64 Cross boundary

`build-release-arm64-cross` is the sole production ARM64 Cross invocation.
Its job, inherited environment, trigger, toolchain, and image inputs remain
protected by the trusted-base policy. Cross cannot be introduced into another
job or hidden in repository automation. Publication still consumes only the
named, verified production artifacts. The former main Cross job and PR-only
full-release ABI job are removed; fast test artifacts make no production ABI
claim. Existing frozen parser, shell, action, and artifact-ownership checks
continue to protect the production lane.

The v0.9.19 recovery retains Ubuntu 24.04 and provisions an
additional **32 GiB** swapfile on the runner root filesystem before the
checksum-pinned `before` resource observation. Fixed host commands create a
new `0600` file and enable it; `swapon --show --bytes`, `/proc/swaps` and
`/proc/meminfo` verify activation and capacity. Any provisioning or capacity
check failure stops compilation. Existing swap stays enabled. The observer
records the resulting total/free swap before and after compilation. No
third-party swap automation or compiler-environment change is involved.
The job has a **240-minute** budget to allow slower disk-backed fat LTO.
Attempts 2 and 3 of v0.9.18 proved host OOM in a single gateway binary `rustc` after
dependencies finished, so reducing Cargo job concurrency does not bound that
process's memory. The immutable v0.9.18 tag was not
published; rerunning it cannot load the replacement producer.

`Cross.toml` image, the complete ordered `pre-build` list, and
`env.passthrough` are allowlisted by identity in `verify_cross_build_policy.py`.
The Cross 0.2.5 image is pinned to the GHCR-published OCI index
`sha256:7f8308a8734d9fcd2ebbe9a3e4bdea74af293f0799d80c3cc341e340cda49a4c`.
The index contains the existing Linux/amd64 host image
`sha256:9e5d86740280e021e5f372afcad2eda7367676f33ec40085b49ee88a2652cfe5`,
which cross-compiles for aarch64. The tag is retained for inventory and drift
monitoring; the digest determines the bytes used by the release.

That image is Ubuntu 16.04 (xenial, glibc 2.23). Every apt package `pre-build`
installs comes from its own configured Ubuntu archive, verified by the base
image's existing Ubuntu archive keyring. This includes bindgen's `clang-6.0` /
`libclang-6.0-dev`, pinned to the exact `xenial-updates` version
`1:6.0-1ubuntu2~16.04.1`, installing libclang under `/usr/lib/llvm-6.0/lib`.
The LLVM 6.0 major, `LIBCLANG_PATH`, ABI contract, fixed empty environment,
wrapper overrides, and passthrough values are retained. The release build adds
no third-party apt repository and fetches no apt key. Removing apt.llvm.org
addresses its release-time availability and trust dependency (#4978, #5955).
The Ubuntu package is LLVM 6.0.0 rather than the former LLVM 6.0.1 snapshot.

The other download is the Linux/x86_64 **host** protoc 25.1 archive, pinned to
`ed8fca87a11c888fed329d6a59c34c7d436165f662a2c875246ddb1ac2b6dd50`.
This is the previously admitted `.github/linux-gnu-abi.toml` checksum, shared
by the GNU sysroot and Cross verifier constants. Cross checks it with
`sha256sum --check --strict` before `unzip`, executable permission changes, or
use. A failed download or checksum stops the command chain. The trusted policy
also binds the GNU manifest's version, archive architecture, and complete URL
to that same identity. A newly downloaded archive never supplies its own
expected checksum. GHCR registry metadata and GitHub's published release asset
were independently read when selecting these pins; GitHub's older v25.1 asset
metadata has a null `digest`, so its downloaded bytes were compared with the
pre-existing admitted checksum rather than treated as a new trust source.

`base-image-digest-refresh.yml` includes a separately frozen, read-only
`cross-image-drift` inventory job. It compares the published tag's OCI index
with the admitted pin and reports drift for review; it cannot rewrite or
approve the Cross pin. Its job and scheduled trigger are checked by both
production validation and trusted-base PR comparison. A rotation must retain
the Linux/amd64 host image and aarch64 target, independently inspect the
published index and artifact identities, and update the trusted policy and
inventory coherently. The Dockerfile refresh continues its existing path.

The hosted `Candidate policy self-test` checks the pinned positive
configuration and rejects missing/floating/substituted image pins, missing or
incorrect protoc checksums, extraction before verification, ignored checksum
failure, self-derived checksums, and mismatched artifact versions/architectures.
Its additional hosted shell test uses the published archive, the admitted
checksum, and real `sha256sum`; extraction is a marker stub. The correct bytes
reach the marker and corrupt bytes must stop before it. No Cross build or
protoc execution occurs in that read-only candidate lane.

**Admission prerequisite.** Candidate success never authorizes a merge. The
trusted-base `cross-build-policy.yml` rejects a PR that edits the verifier;
`CI Plan` also rejects those frozen-file edits, and `CI Policy` validates Cross
against the base's exact image and pre-build identities. An independently
reviewed trusted-base policy rotation must admit these exact inputs and the
refresh contract on `main` before an ordinary PR can pass. Do not override-merge
a failed required check, loosen the protected-file comparison, or add a manual
build dispatch to bypass admission. If the owner has no authorized rotation
mechanism, park the proposal for an explicit owner decision about that
mechanism. Once the trusted base contains the reviewed verifier, update the PR
with a normal merge and obtain fresh required checks for its exact head.
Publication still requires successful canonical evidence for every required
check on the selected commit; no candidate result substitutes for it.

Remaining availability risk: Ubuntu could remove this exact LLVM package
version or move xenial to `old-releases.ubuntu.com`. Either change fails apt
installation and requires a reviewed policy rotation. The signed apt archive
remains a build-time dependency; this fix does not claim a fully offline build.
No release version or build-profile change is part of this rotation.

##### Trusted-base relevance for required live gates

`gateway-api-conformance.yml`, `mesh-e2e-sidecar-live.yml`,
`mesh-e2e-service-waypoint-live.yml`, `multicluster-federation-live.yml`,
`multicluster-poller-partition-live.yml`, and `ambient-host-udp-live.yml`
publish required status checks that may legitimately
skip their expensive live job when a pull request touches nothing relevant. That skip is a security boundary: if
the relevance verdict were computed by the pull request's own copy of
`.github/scripts/live_suite_path_filter.py`, a pull request could widen
`SUITE_PATTERNS`, declare itself irrelevant, skip the live job, and still turn
the required gate green.

These workflows therefore share one byte-identical relevance job, frozen in the
trusted verifier as `LIVE_SUITE_RELEVANCE_JOB_TEMPLATE` and enforced absolutely
by `live_suite_relevance_errors` in exact validation *and* in pull-request
comparison. Only the display name, temp-file slug, and `--suite` selector
differ. `Gateway API Conformance` joined the contract for GHSA-c57q-j5hg-w4vc:
its `changes` job had run the pull request's own copy of the filter, so a pull
request could make its own diff irrelevant and turn the required `gate` green
without the lab. Its load-bearing properties:

- The relevance script comes from the base-branch tip of the **base**
  repository, never from the pull-request checkout. This holds for fork pull
  requests too, because `github.base_ref` always names a branch in the base
  repository and `origin` is the base repository.
- That tip is resolved **once** to a full 40-hex commit id, and every later read
  goes through that id and then through the blob's own object id, so a push to
  `main` between validation and execution cannot swap the script (TOCTOU).
- `github.base_ref` is untrusted text: it is charset- and shape-validated before
  it can reach a refspec, so no option, pathspec, or revision-syntax
  metacharacter (`-`, `..`, `:`, `^`, `~`, `@{`, glob characters) can be
  smuggled into a git invocation.
- The tree entry must be a single regular blob (`100644`/`100755`) at the pinned
  path and at most 256 KiB. A symlink (`120000`), gitlink (`160000`), tree,
  missing entry, multi-entry match, or oversized blob fails closed.
- Every failure path exits non-zero, and the emitted verdict must literally be
  `true` or `false`, so acquisition or execution failure fails the gate instead
  of defaulting to "irrelevant".
- The filter runs under `python3 -I`, so nothing the pull request committed can
  be imported into the trusted interpreter.

Freezing the relevance job alone would not be enough — a pull request could
leave it untouched and instead rewrite the live job's `needs`/`if`. The binding
`needs: changes` plus `if: needs.changes.outputs.relevant == 'true'` is
therefore part of the same contract, and deleting a governed workflow outright
is rejected as well.

The change set the job hands the classifier is a newline-delimited
`git diff --name-only --no-renames "${trusted_sha}...HEAD" | sort` listing.
Git C-quotes any pathname carrying a newline, a quote, a backslash, or a
non-ASCII byte, so a quoted record names a *different* path than the one on
disk. `live_suite_path_filter.py` therefore refuses to classify any record that
is not a normal repository-relative pathname (conservative
`[A-Za-z0-9._+@~ /-]` charset; no absolute path, `.`/`..`/empty component,
trailing slash, or surrounding whitespace). Refused records are withheld from
pattern matching and from the step summary, and their presence forces
`relevant=true`: a record the classifier cannot read must never be mistaken for
"no relevant file changed". The suite is also forced to run on `push` and
`workflow_dispatch` through `--force-run`.

###### Optional suites on the same pattern

Issue #3908 moved three optional suites off pull-request-supplied `paths:`
triggers and onto the same posture:

- `node-waypoint-ebpf-live.yml` already had a trusted-base classifier — the
  `production-dockerfile-plan` job reading `ci_runtime_plan.py` — so it did not
  get a second one. Two relevance jobs gating one live job is precisely the
  "either gate bypasses the other" hazard; the existing planner stayed the sole
  authority and only the trigger and the aggregate changed. Its planner,
  bindings, and aggregates are now frozen by `NODE_WAYPOINT_RELEVANCE_CONTRACT`
  (see below).
- `istio-status-cas-live.yml` and `cni-lifecycle-live.yml` gained a `changes`
  job matching the `LIVE_SUITE_RELEVANCE_JOB_TEMPLATE` text above apart from
  the display name, slug, and `--suite` selector. Both are now entries in
  `LIVE_SUITE_RELEVANCE_CONTRACTS`, so that text match is a freeze.

These three aggregates (`NodeWaypoint eBPF Live`, `Istio Status CAS Live`,
`CNI Lifecycle Live`) are **not** branch-protection-required and must not be
added to `REQUIRED_MERGE_GROUP_WORKFLOWS` or `DEDICATED_REQUIRED_CHECKS`;
`verify_required_ci.py` asserts that, and asserts each keeps the canonical
input-less `pull_request`, `merge_group` with exactly `checks_requested`,
and `push: branches: [main]` trigger shape. Freezing the *shape* of an optional
gate is not the same as making it required, and neither contract below makes
one required.

###### NodeWaypoint relevance contract

`node-waypoint-ebpf-live.yml` cannot be carried by
`LIVE_SUITE_RELEVANCE_CONTRACTS`: its relevance job is
`production-dockerfile-plan` rather than `changes`, it runs `ci_runtime_plan.py`
rather than `live_suite_path_filter.py`, one trusted read emits **two** verdicts
(`relevant` for the production-image smoke and `node_waypoint_relevant` for the
live datapath), and its live job binds fail-closed as
`!cancelled() && … != 'false'` rather than `== 'true'`. Widening the shared
mechanism to absorb those four differences would put the branch-protection-
required live gates behind a more permissive, more parameterised template for
the sake of one gate that is deliberately not required.

Trusted policy therefore carries a second, additive contract —
`NODE_WAYPOINT_RELEVANCE_CONTRACT` plus `NODE_WAYPOINT_FROZEN_JOBS`, enforced by
`node_waypoint_relevance_errors` from both `validate_workflow_collection` and
`compare_pr_workflow_collection`, absolute in exact and pull-request mode alike:

| Job | Frozen |
|---|---|
| `production-dockerfile-plan` | whole job |
| `production-dockerfile-smoke` | whole job (aggregate) |
| `node-waypoint-ebpf-live-gate` | whole job (aggregate) |
| `production-dockerfile-smoke-default` | whole anonymous-reader job |
| `production-dockerfile-smoke-default-write` | whole trusted-main writer job |
| `production-dockerfile-smoke-ebpf` | `needs` + `if` only |
| `node-waypoint-ebpf-live` | `needs` + `if` only |

The planner is frozen whole because its base-ref charset/shape validation,
single object-id pin, blob type/mode/size checks, `python3 -I` isolation,
`true|false` verdict guard, and both `emit_suite_verdict` calls are one
fail-closed unit. The two aggregates are frozen whole because their condition
chains are the entire difference between "skipped because the trusted base
proved irrelevance" and "green because the live job never ran". The remaining two
consumer jobs keep only their binding frozen, because their bodies are ordinary
build and live-test recipes that must stay editable. Deleting the workflow is
rejected too: a contract a `git rm` retires is the same weaker-than-it-looks
coverage issue #3908 was filed for.

The contract freezes **how** relevance is decided, not **which paths** are
relevant. The frozen planner job has no path list of its own. It reads
`ci_runtime_plan.py` from the trusted base and runs
`emit_suite_verdict node-waypoint-ebpf-live node_waypoint_relevant`. The
`node-waypoint-ebpf-live` patterns in `SUITE_PATTERNS` therefore change through
an ordinary pull request, with no edit to `verify_cross_build_policy.py`. The
change applies to pull requests opened against the base after it merges; the
pull request that edits the patterns is itself planned by the old base copy.

With both contracts in place, neither `changes` job nor the NodeWaypoint
planner-to-live-to-aggregate posture can be rewritten by a pull request
(issue #3908).

##### Admitted fuzz/property lane

Issue #2461 requires a short deterministic property/fuzz smoke in ordinary CI
and a longer sanitizer-backed scheduled lane. The trusted policy rejects any new
Cross-readable executable surface in `ci.yml` outside the protected ARM64 job,
so rather than relaxing that rule the policy admits **exactly three** byte-frozen
shapes and nothing else:

- `CI_FUZZ_SMOKE_JOB` — the entire `fuzz-smoke` job in `ci.yml`. A repository
  that has not adopted it may omit it; once the trusted base carries it, a pull
  request may neither remove nor alter it. Its surfaces, and only its surfaces,
  are then withheld from the `ci.yml` surface comparison; a top-level surface
  and every other job's surfaces are unaffected. Every command, action pin,
  toolchain pin (`nightly-2026-09-30`), cache key, and event gate of the
  property gate is part of the contract. All automation commands are inline and
  cannot be redirected through a repository-supplied script; the read-only job
  necessarily compiles and executes pull-request-authored Rust tests. The
  frozen job installs `protobuf-compiler` before invoking Cargo because the
  workspace build script requires `protoc`. The libFuzzer half of the contract
  — `cargo-fuzz 0.13.1`, the ten target names, every bound (`-runs`,
  `-max_total_time`, `-max_len`, `-timeout`, `-rss_limit_mb`) — belongs to
  `FUZZ_SANITIZER_SMOKE_WORKFLOW`, which hosts the push-to-main budget. Its
  1024 MiB RSS cap leaves bounded headroom above
  the roughly 400 MiB baseline of the fully linked, sanitizer-instrumented fuzz
  binaries.

  Because a whole-job freeze cannot express an edit, a change to *where* each
  half of the lane runs (#3902, #4238) or to *which targets* the budget covers
  (#4442) is admitted as two byte-frozen **generations** with a one-way
  transition between them (`CI_FUZZ_SMOKE_JOB_GENERATIONS`, oldest first). See
  [Admitted `fuzz-smoke` generations](#admitted-fuzz-smoke-generations).
- `FUZZ_WORKFLOW` — the whole of `.github/workflows/fuzz.yml`. A repository
  that has not adopted it may omit it; once the trusted base carries it, a pull
  request may neither remove nor alter it. Whole-file
  equality is the contract because a scheduled lane's triggers, permissions, and
  concurrency are as security-relevant as its steps. It is `schedule` +
  input-less `workflow_dispatch` only (no untrusted head can schedule it),
  read-only at workflow and job level, references no secret, pins every action
  to a full commit SHA, bounds every libFuzzer run in wall time / input length /
  per-input timeout / RSS, re-checks each scheduled target against a literal
  allowlist before it reaches a command line, rejects symlinks and other
  non-regular crash-artifact objects, and bounds regular artifacts by size and
  count **before** publication — with the upload gated on that bounding step
  having succeeded, from one fixed path, at short retention. Its environment
  carries the same empty wrapper and `RUSTFLAGS` overrides as the smoke job.
  The single consolidated job compiles once with 16 codegen units and a
  180-minute outer deadline across all ten targets; each target remains
  independently capped at 300 seconds, so build variance cannot widen the
  actual fuzzing budget. It prepares its swap file with the same
  `prewrite_snapshot_swap.sh` step as the push-to-main budget.
- `FUZZ_SANITIZER_SMOKE_WORKFLOW` — the whole of
  `.github/workflows/fuzz-smoke-main.yml`, the push-to-main bounded libFuzzer
  budget that the adopted `fuzz-smoke` generation no longer carries. Same
  whole-file rules as `FUZZ_WORKFLOW` (absent until adopted, then neither
  removable nor editable). It is `push` to `main` + input-less
  `workflow_dispatch` only, serialized with `cancel-in-progress: false` and
  `queue: max` (GitHub's default `queue: single` would replace the pending run
  whenever a third push arrives, so a commit whose fast `CI` went green could
  skip its own sanitizer run), read-only, secret-free, clears every wrapper input and `RUSTFLAGS`, extends
  swap by 16 GiB and prepares it for snapshot-root hosts with the repository script
  `prewrite_snapshot_swap.sh`, caches only the Cargo registry (`cache-targets: "false"`,
  main-only `save-if`), and carries `CI_FUZZ_SMOKE_BOUNDED_BUDGET`,
  `CI_FUZZ_SMOKE_PARSER_BUDGET`, and `CI_FUZZ_SMOKE_DATAGRAM_BUDGET` verbatim
  exactly once each. `fuzz_budget_placement_errors` refuses a `ci.yml` whose
  admitted `fuzz-smoke` generation lacks the budget unless this file is present
  and frozen, so the budget can move between the two frozen texts but never
  drop out of the schedule.

A lane nothing observes is not a gate, so adopting `CI_FUZZ_SMOKE_JOB` also has
to make it a required input of the `test` (`Tests`) aggregate. That aggregate is
Cross-sensitive to the pull-request scan, so its per-job digest surface moves the
moment the wiring lands. The policy therefore admits **exactly three** further
lines, each byte-exact and each anchored immediately after the trusted-base
`lint` line it must follow (`CI_FUZZ_SMOKE_AGGREGATE_INSERTIONS`):

- `      - fuzz-smoke` in the aggregate `needs` list, after `      - lint`;
- `add_row "Fuzz Smoke" "${{ needs.fuzz-smoke.result }}"`, after the `Lint` row;
- `require_planned_gate "Fuzz Smoke" "${{ needs.fuzz-smoke.result }}" "${{ needs.ci-plan.outputs.run_fuzz_smoke }}"`,
  immediately after the single exact `Lint` required-gate assertion line
  (`CI_FUZZ_SMOKE_LINT_GATE_ANCHORS`, which accepts either the legacy `run_rust`
  or granular `run_lint` gate expression during the granular-CI transition).

Only those three lines are withheld, only when the `fuzz-smoke` job itself is
present and byte-identical, and they are withheld from *both* sides of the
comparison — so every other byte of the aggregate is still compared against the
trusted base. A missing, duplicated, tampered, relocated, or advisory-only
reference, and any unrelated aggregate edit, is still rejected. Withholding is
symmetric, so a separate one-way check
(`ci_fuzz_smoke_aggregate_removal_errors`) keeps a pull request from taking the
wiring back out once the trusted base carries it. The aggregate `test` job is not
otherwise exempt, and no other job, action, automation surface, publisher
contract, top-level `env`/trigger, or Cross token is affected.

No admitted generation, and neither frozen fuzz workflow, names the protected ARM64
target or the Cross executable, requests write permission, or references a
secret; the verifier self-tests assert each of those directly, plus rejection of
budget widening, unpinned or mutable action/tool pins, local-action
substitution, shell indirection, untrusted interpolation, broadened triggers or
permissions, arbitrary target selection, ungated publication, and widened
artifact paths.

Because only the repository-root Cargo configuration is validated, a committed
`.cargo/config[.toml]` anywhere below the root is rejected outright
(`validate_nested_cargo_configuration_tree`): the fuzz lane runs with
`working-directory: fuzz`, and a nested Cargo configuration there would be an
unreviewed place to set a target linker, runner, or rustflags.

###### Admitted `fuzz-smoke` generations

The whole job is frozen, so neither moving the lane nor extending its target
list can be an edit. `CI_FUZZ_SMOKE_JOB_GENERATIONS` therefore lists the job's
admitted texts oldest first, and a generation retires once its successor is on
`main`. No transition is open, so one generation remains:

- `CI_FUZZ_SMOKE_JOB` — the deterministic property smoke alone
  (`cargo test --locked` in `fuzz/`), the required gate on `pull_request`,
  `merge_group`, the push to `main`, and `workflow_dispatch`, cached under the
  `fuzz-property-smoke` key at line-tables-only debuginfo, with a 60-minute
  deadline and a bounded 12 GiB `/mnt` swap extension before the build (see
  [Fuzz lane runner losses](#fuzz-lane-runner-losses-2026-11)). The bounded libFuzzer budget lives verbatim in
  `FUZZ_SANITIZER_SMOKE_WORKFLOW`. Measured reason (2026-11-09 test sweep):
  over 14 main runs the in-CI sanitizer shape took 44–78 minutes against a
  next-longest job of 20–30 minutes, because its sanitizer build (~47 minutes
  plus ~8 minutes of serial per-target rebuilds) bought fewer than ten seconds
  of fuzzing.

Every earlier generation is retired: #3902/#4238's lane split (the budget
moved off pull requests and then the merge queue), #4442's seventh bounded
invocation for `datagram_client_address` (its own 64 KiB `-max_len`, every
other bound identical to the loop's), #6584's `ocsp_response` / `jwt_svid` /
`tls_material` loop, #6573's BoringCache retirement, the in-CI sanitizer
shape that the 2026-11-09 sweep moved to `fuzz-smoke-main.yml`, and #7100's
property gate without the swap extension
(`CI_FUZZ_SMOKE_PROPERTY_GATE_WITHOUT_SWAP_JOB`), retired after #7398's swap
step reached `main`.

A change to what the job runs edits the byte-frozen `fuzz-smoke` job together
with the policy that admits it: the new text becomes `CI_FUZZ_SMOKE_JOB`, and
the current text stays admitted under another name as the retired end until the
successor is on `main`. Any pull request that edits
`verify_cross_build_policy.py` fails `CI Plan` ("frozen policy files changed")
and `Trusted Cross Build Policy` ("trusted cross-build policy files cannot be
changed by a pull request"), so the policy half lands first through the owner's
reviewed policy migration (admin merge), with `main`'s existing `ci.yml` still
validating against it. The workflow half then passes `Trusted Cross Build
Policy` as an ordinary pull request. The two halves may instead land together in
one admin-merged pull request (#7398 did); the append-a-successor shape is the
same either way, and the retired end is deleted by the next policy edit. Only a
frozen job with no generation list, such as `AMBIENT_HOST_UDP_LIVE_JOB`
(#7385), is changed by replacing its constant in place.

What is invariant across every generation:

- the property smoke runs the same `cargo test --locked` and is the required
  full-mode `pull_request` and `merge_group` gate;
- the six-target loop is byte-identical wherever it runs. The self-test asserts
  `CI_FUZZ_SMOKE_BOUNDED_BUDGET` — the six `Fuzz smoke target:` markers, the
  `cargo fuzz run --codegen-units 16` invocation, and `-runs=512`,
  `-max_total_time=8`, `-max_len=4096`, `-timeout=2`, `-rss_limit_mb=1024` —
  appears exactly once in every budget host (a generation that carries it, or
  `FUZZ_SANITIZER_SMOKE_WORKFLOW`), so a change can never move or extend the
  lane and relax its bounds at the same time;
- the seventh invocation and the parser-target loop are frozen the same way.
  `CI_FUZZ_SMOKE_DATAGRAM_BUDGET` and `CI_FUZZ_SMOKE_PARSER_BUDGET` must each
  appear exactly once in every budget host, and the self-test separately
  asserts their 64 KiB `-max_len` and each shared bound;
- the bounded budget runs only on the push to `main` and on manual dispatch,
  through `FUZZ_SANITIZER_SMOKE_WORKFLOW`'s only two triggers;
- the job installs no compiler-cache wrapper and references no local action.
  Like the scheduled and push-to-main fuzz lanes it clears `RUSTC_WRAPPER`,
  `CARGO_BUILD_RUSTC_WRAPPER` and `RUSTFLAGS` at job level, because the root
  Cargo configuration selects a mold linker this lane does not install and a
  runner-level wrapper must not reach the build. The `setup-sccache` store it
  used to install was never persisted and measured 0 hits on main (#7285);
- the restored `fuzz-property-smoke` target directory is the lane's only
  compiler reuse, persisted by the pinned `Swatinem/rust-cache` step under
  `save-if: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}`
  and nothing else. That predicate is the cache-quota control: `pull_request`
  (same-repository PR refs and forks), `merge_group`, and `workflow_dispatch`
  may restore a fuzz cache but cannot publish one;
- telemetry: the property gate prints `Fuzz property smoke seconds` and the
  lane shape; the sanitizer budget prints `Fuzz sanitizer lane seconds` and its
  `Fuzz build resources:` records.

A transition is exact on both ends and one-way. `admitted_fuzz_smoke_errors`
accepts a `fuzz-smoke` job only at an admitted text (or absent);
`admitted_fuzz_smoke_removal_errors` refuses both removal and a move to a lower
generation. That direction check is load-bearing rather than decorative: every
admitted generation is withheld from *both* sides of the surface comparison, so
the digest comparison alone would accept a revert. Whenever a transition is
open, the self-test drives it through `compare_pr_workflow_job` in both
directions. It always re-runs every shared tamper mutation against each
generation, and adds adopted-generation
mutations covering what #3902, #4238, and #4442 introduced — restoring the
sanitizer budget to pull requests, dropping it from the push to `main`,
re-adding it to the merge queue (now as `FUZZ_SANITIZER_SMOKE_WORKFLOW`
mutations), returning any libFuzzer run to the adopted property gate,
restoring the fat cache key or full debuginfo, skipping the property gate on pull requests,
allowing untrusted cache writes, adding a third-party sccache installer,
leaving the rustc wrapper input to the runner, enabling the credential-bearing
GHA backend, widening the cached directory, deleting the `datagram_client_address` invocation, re-bounding it to
the generic 4 KiB ceiling, and pointing it at a target the loop already covers.

The scheduled lane's own contract carries the same target inventory: the
`fuzz.yml` freeze includes `datagram_client_address` in both the target list and
the shell allowlist, and the self-test rejects a revision that drops it from
either.

The aggregate wiring is unaffected: this is still one job named `fuzz-smoke`,
so `CI_FUZZ_SMOKE_AGGREGATE_INSERTIONS` and the `require_planned_gate "Fuzz Smoke"`
assertion are byte-identical across the transition. The `ci-plan`
`run_fuzz_smoke` output keeps gating the property job; the push-to-main
sanitizer workflow has no planner and runs on every push to `main`, exactly as
the retired step did (the planner sets every gate on a push to `main`).

Delete a retired generation from `CI_FUZZ_SMOKE_JOB_GENERATIONS`, with any
self-test row that names it, once its successor is on `main`.

###### Fuzz lane runner losses (2026-11)

Both fuzz smoke lanes compile the whole `ferrum-edge` library as one rustc
process, and on the 16 GB `ubuntu-26.04` runner that compile intermittently
took the runner down with no job log ("The hosted runner lost communication
with the server", or exit 143 with "The runner has received a shutdown
signal"). Main pushes 2026-11-13..16:

- `Fuzz Smoke` (property gate, required in `Tests`): 3 of 27 attempts died in
  `Run deterministic property smoke tests` (exit 143 on `4560df06b` with a
  warm `fuzz-property-smoke` cache, during the `ferrum-edge` compile; runner
  lost on `f351f1c38` and `0bf12260d`). It already ran at two jobs and
  line-tables-only debuginfo, but its only swap step left with the sanitizer
  budget in the 2026-11-09 sweep (#7100), so it compiled against the image's
  3 GB swap. It now provisions the same bounded 12 GiB `/mnt` swap file as the
  eBPF, netns and coverage compiles. The swap step changes no `CARGO_*`
  variable, so the `fuzz-property-smoke` cache key is unchanged.
- `Fuzz sanitizer smoke` (`fuzz-smoke-main.yml`, not required): 8 of 30 runs
  lost the runner inside `Run bounded libFuzzer smoke budget` at 58-60
  minutes, even with its 12 GiB swap file. Its resource observer shows why: in
  a passing run the AddressSanitizer release compile of `ferrum-edge` climbed
  from about 3 GiB to 15 GiB resident plus 9 GiB of swap within five minutes of
  `Compiling ferrum-edge`, left under 200 MiB available, and paged about 28 GiB
  out over the compile. Capping that step at `CARGO_BUILD_JOBS=2` with
  `CARGO_PROFILE_RELEASE_DEBUG=line-tables-only` was tried on a branch
  (`workflow_dispatch` run 43900143614) and lost the runner the same way, so it
  was not adopted (cargo-fuzz 0.13.1 already passes
  `profile.release.debug="line-tables-only"`, so that trial showed the two-job
  cap was insufficient at O3). `fuzz/Cargo.toml` now compiles the release
  profile that cargo-fuzz uses at `opt-level = 2` with a
  `[profile.release.package.ferrum-edge]` override to `opt-level = 1` and
  `debug = "line-tables-only"` (aligning direct Cargo builds with the hosted
  lanes), targeting the LLVM optimization IR growth in that crate without
  editing either frozen workflow (see
  [fuzz.md](fuzz.md#sanitizer-build-profile)). Hosted `Fuzz build resources:`
  records on the new profile are the evidence. The runner was still lost
  afterwards. In the 50 latest attempts on 2026-12-26 (#8255), all 41 passing
  ones ran on Azure hosts and none on an AWS host. The eight lost ones left no log,
  so their host is not known. That they were AWS hosts is an inference: it fits the
  absence of AWS hosts among the passing runs and the tests in
  [Lost runners on snapshot-root hosts](#lost-runners-on-snapshot-root-hosts).
  Their two to three seconds for `Set up job` fit too, but some passing Azure runs
  also needed two.
  Both sanitizer workflows now run `prewrite_snapshot_swap.sh` after `swapon`. Of
  eleven trial runs with that step, all passed, but only one tests it: run
  51977513478 was on an AWS host with a snapshot root, wrote the file out in 58
  seconds and finished all ten targets after paging out 55 GiB. Its swap use
  reached 14.8 of 15.0 GiB, so the push-to-main file grew from 12 to 16 GiB.
  The 16 GiB size has only run on Azure hosts so far. The
  compile still needs about 27 GiB of memory plus swap. No profile setting changed
  that much; see [fuzz.md](fuzz.md#sanitizer-build-profile).

##### Release image-family contract (`-ebpf-tools`)

`release.yml` publishes three production image families, `:<tag>`,
`:<tag>-ebpf` and `:<tag>-ebpf-tools`, and every job that publishes by wildcard
is frozen byte for byte. The trusted publication tables
(`PUBLISH_EXACT_JOB_CONTRACTS`, `PUBLISH_CONTROL_CONTRACTS`,
`PUBLISH_ARTIFACT_STEP_CONTRACTS`, `DIGEST_ARTIFACT_OWNERS` and
`PUBLISH_CLOSED_JOB_FIELDS`) hold the complete `-ebpf-tools` contract:

- the `docker-ebpf-tools-manifest` job: its `needs` and its whole step list,
  including the `docker-ebpf-tools-digest-*` download pattern, the
  `/tmp/digests-tools` working directory, and every published tag;
- the tools build/export/upload steps inside the single `docker-ebpf` job, and
  sole ownership of the `docker-ebpf-tools-digest-` wildcard by that same job;
- the extended `create-release` `needs`, the gating rationale comment that
  shares its `name:` field block, and its release notes;
- an `attest-release-images` job that resolves, cross-registry-compares, SBOMs,
  provenances, signs, attests, and verifies all three families in both
  registries.

The credentialed `docker-ebpf` producer is closed over its complete ordered
job-field set and its entire `steps:` list, and the tools manifest is closed
the same way. An extra context-rewrite step, an alternate runner,
`continue-on-error`, `if`, `environment`, `container`, `services`, or any other
added job control is therefore a contract violation even when every named
build/upload fragment remains unchanged.

The contract is enforced twice. `validate_publish_control_contract` holds the
proposed file to it as an absolute property, so a partial or extra family, an
extra publisher or tag, an alternate action/runner/permission/`needs`/step, a
missing attestation operation, and a mixed digest name space are all rejected.
The pull-request comparison (`compare_pr_publish_control_contract`) also refuses
any change to the frozen text against the trusted base. Dropping a family is
therefore an ordinary frozen-text change, made as a reviewed policy edit on
`main`, never by a pull request. The `docker-ebpf-tools-digest-` prefix is also
refused to repo-local composite actions, because a local action is never a
digest owner. The generic pull-request scan still hashes every Cross-sensitive
release job and requires the two revisions to agree, so a Cross command, a
`CROSS_*` input, or any other executable surface added anywhere in the file is
rejected whatever else is valid.

The `-ebpf-tools` family landed through a one-time, admitted two-family to
three-family transition (PR #3768), with a projection that let the Cross-surface
comparison read the adoption. Both were retired once `main` carried the
three-family shape (#7281); the policy now admits only that shape.

##### `fips-build.yml` generation transitions (none open)

No whole-file `fips-build.yml` generation transition is open, and the verifier
no longer carries the mechanism. Its admissions (PR #3889, retired by #3943;
PR #3950; and the issue #4018 `fips-test-build` memory mitigation) are all
spent: each destination landed on `main` and later edits moved the file past
both pinned digests. Every `fips-build.yml` edit is compared by the normal
fail-closed Cross surface scan.

##### Coverage-shard compile-memory knobs (issues #4099 / #4368)

`Coverage Shard (lib-unit)` can be killed with `exit code 143` and "The runner
has received a shutdown signal" **during the instrumented compile**, before any
test runs. The log matches `fips-test-build` (issue #4018): the last
`Compiling` line is followed by tens of minutes of silence, then a shutdown
signal. Because `Merge Coverage` depends on the shards and is a required check,
that ejects otherwise-green PRs from the merge queue under concurrent
merge-group load — exactly when the queue is trying to drain. Coverage adds
`-C instrument-coverage` on top of `[profile.dev] debug = true` (inherited by
`test`), so the per-thread LLVM module is even larger than the FIPS
test-binary tail.

Issue #4368 is that recurrence after the `#4099` mitigation: jobs=3, line-table
debug info, additive swap, and `timeout-minutes: 75` still sat on both hosted
ceilings. The repair lowers peak compile concurrency and raises the job
deadline; it does not drop `--lib` or `--test unit_tests`, and it does not split
the combined llvm-cov invocation.

The `coverage-shard` job therefore uses the **safe** memory-capping knobs that
do not require a Cross generation transition (retaining `line-tables-only`
debuginfo while FIPS `fips-test-build` uses `debug=0`); this subsection admits
no `WORKFLOW_DIRECTORY_JOB_GENERATION_TRANSITIONS` pair.

| Knob | FIPS `fips-test-build` (#4018) | Coverage `coverage-shard` (#4099 / #4368) |
|---|---|---|
| `CARGO_BUILD_JOBS` | Job-level env `3`; caps rustc codegen threads inside the large crates | Job-level env **`2`**. `#4099` kept `3`; `#4368` lowered it after PR #4336 run `33219849557` job `99020110238` reproduced the compile-phase exit-143 stall at `Compiling testcontainers v0.27.3` with jobs=3, line-tables, and additive swap already on |
| `timeout-minutes` | Job-specific (FIPS compile/test budget) | **`timeout-minutes: 120`**. The `#4099` comment claimed the combined lib+`unit_tests` invocation fit 75 minutes; PR #4347 run `33223661366` attempt 1 job `99027333486` was still passing tests when that deadline canceled it. GitHub cannot set per-matrix-row timeouts, so the shared `coverage-shard` job carries the lib-unit budget; integration shards still finish far earlier |
| Debuginfo on `dev` **and** `test` | `CARGO_PROFILE_{DEV,TEST}_DEBUG=0` (with `SPLIT_DEBUGINFO=off`, `CODEGEN_UNITS=256` across all 4 FIPS Cargo jobs; `#4018` previously used `line-tables-only`) | `line-tables-only` added in `#4099`. Drops variable-level DWARF only. Line/region attribution comes from `-C instrument-coverage` mapping, not DWARF locals, so `cargo llvm-cov` reports stay equivalent |
| Additive swapfile | Best-effort 8 GiB `/mnt/ferrum-fips-swapfile` (workflow is digest-frozen, so the step must not fail-close) | **Not added.** `coverage-shard` already enlarges swap with a fail-closed 12 GiB `/mnt/ferrum-swapfile` (same pattern as `ci.yml` `test-unit`). A second Ferrum swapfile would be redundant; converting the existing step to best-effort would not lower compile memory |

Instrumentation, shard matrix, test filters, and `cargo llvm-cov` /
nextest invocation flags are unchanged. No coverage shard is removed or
narrowed. Action pins and tool installs are unchanged. `.github/scripts/verify_coverage_workflow.py`
pins `CARGO_BUILD_JOBS=2`, `timeout-minutes: 120`, and the combined `--lib` /
`--test unit_tests` invocation so those knobs cannot drift without failing
Coverage Plan.

##### Admitted CI job SHA-256 generation transitions

`ci.yml` is a protected workflow. The ARM64 job stays digest-frozen; every other
job the pull-request scan reads as Cross-sensitive is compared by its whole-job
SHA-256. When a reviewed change has to rewrite one of those jobs, the trusted
policy admits an exact retired→adopted pair instead of relaxing the scan
(`CI_JOB_GENERATION_TRANSITIONS` in `.github/scripts/verify_cross_build_policy.py`).

The table is currently **empty**. Every pair it has held is retired:

- PR #7365's `ebpf-live` / `netns-capture-live` pairs, which admitted the
  12 GiB `/mnt/ferrum-swapfile` step PR #7366 added (both jobs build the ~15 GB
  library test harness): each destination is main's live job text.

- PR #3911's `performance-regression` pair (issue #3906): the job has moved out
  of `ci.yml` into `performance-regression.yml`, so the pair can never match a
  `ci.yml` revision again.
- PR #3915's `ebpf-live` / `netns-capture-live` / `two-cluster-mesh-live` pairs
  (issue #3900), which admitted the per-suite planner-gate split: #3915 landed
  and later changes moved all three jobs on `main`, so neither end of any pair
  is a state `main` is in.
- The four issue #6573 pairs (`build-binaries`, `ebpf-live`,
  `netns-capture-live`, `two-cluster-mesh-live`), which retired BoringCache from
  the Cross-sensitive cached jobs: each pin-normalized destination is main's
  live job text. The `BORINGCACHE_ENABLED` top-level `env` allowance went with
  them, so any edit to the protected top-level `env` is refused again.
- PR #3913's `ci-plan` / `test` pairs and PR #3916's `build-binaries` pair:
  their destinations reached `main`.
- PR #4355's `build-binaries` / `build-release-binaries` pairs (issue #4301):
  both destinations landed on `main`, and the issue #4423 predecessor has since
  moved both jobs again on `main` directly. Both producers are held to `main`'s
  own text by the ordinary whole-job surface comparison, and absolutely by
  `linux_gnu_producer_contract_errors` — see the standing contract below.

A future entry follows the same rules. Each digest is the SHA-256 of
`extract_job_block` text over pin-normalized job text, the form the comparison
loads. Both ends are exact, the binding includes the job name, the move is
one-way, and only that job's `job:<name>:*` surfaces are withheld for that one
pair. The candidate supplies no digest. Overlapping destinations that do not
share a retired text are never chained into one pair, because that would invent
a merged text that does not exist; each needs its own predecessor once the first
destination is the trusted base. `fuzz-smoke` is not in this table; it uses
`CI_FUZZ_SMOKE_JOB_GENERATIONS`. RETIREMENT IS MANDATORY: once each destination
is on `main`, delete that tuple, because a spent tuple only widens what a pull
request may claim.

##### Published x86_64 GNU producer contract (standing)

`linux_gnu_producer_contract_errors` is an ABSOLUTE check on the proposed
revision, not a comparison against the trusted base, and it is permanent
rather than a transition admission. It binds as soon as the repository
references `.github/scripts/build_linux_gnu_sysroot.sh`, so a revision that
predates the builder is unaffected and the trusted-policy predecessor could
land before the workflow change.

For the one producer — `build-release-binaries` in `release.yml` (`release.yml`
has no separate table or contract of its own: the binding includes the job name,
so a `release.yml` job is named here directly) — the check requires the job to:

- run the pinned sysroot builder exactly once, under
  `matrix.target == 'x86_64-unknown-linux-gnu'`;
- exclude that target from every publishing native compile;
- ABI-scan and smoke `release-assets/ferrum-{edge,cni}-linux-x86_64` before
  `Upload artifacts`;
- never hand the scanner a `target/x86_64-unknown-linux-gnu/...` build-tree
  path;
- be the only job that uploads the canonical artifact name;
- pin the sysroot image, the protoc archive digest, and both baseline smoke
  images in its job-level `env:`, to the literals the trusted policy hardcodes
  (issue #4423 — see "GNU sysroot identity pins" below);
- set `persist-credentials: false` on its `actions/checkout` step (issue
  #4423): the job bind-mounts the whole workspace read-write into a root
  container that installs packages and runs every dependency's `build.rs`, so
  the checkout must not leave `http.https://github.com/.extraheader` in
  `.git/config`.

##### GNU sysroot identity pins (issue #4423)

`.github/linux-gnu-abi.toml` names the container image that compiles the
published x86_64 GNU binaries and the protoc archive that image executes as
`build.rs`'s code generator. That file is pull-request-editable, and
`verify_linux_gnu_abi.py` — which reads it — runs from the pull request's own
checkout. Before issue #4423 the only constraint on the image reference was
that *some* `@sha256:` digest was present, and the only constraint on
`protoc_url` was that its archive hashed to the 64-character hex string the
same pull request supplied. A merged change to
`image = "ghcr.io/<attacker>/almalinux@sha256:…"` would have produced the
released `ferrum-edge-linux-x86_64` / `ferrum-cni-linux-x86_64` bytes, their
`.sha256` sidecars and the default container images, with every gate green.
At that historical point main also published a moving `latest` prerelease;
that publishing path was removed by the version-tag release split.

The identity now lives in the trusted base, in two places that must agree:

1. The producer job pins `LINUX_GNU_SYSROOT_IMAGE`,
   `LINUX_GNU_PROTOC_SHA256`, `LINUX_GNU_SMOKE_FLOOR_IMAGE`, and
   `LINUX_GNU_SMOKE_UBUNTU2204_IMAGE` in its own job-level `env:`.
   `build_linux_gnu_sysroot.sh` and `smoke_linux_gnu_baseline.sh` already
   refuse to run when those disagree with the TOML, so a pull request that
   edits the contract file alone breaks the build. The literals themselves are
   held to the trusted constants by `linux_gnu_producer_contract_errors`, an
   absolute check — so a pull request that moves the TOML **and** the matching
   `env:` pin together is refused on the `env:` half.
2. `linux_gnu_contract_pin_errors` re-validates `.github/linux-gnu-abi.toml`
   itself against the same constants. It reads the file through
   `--linux-gnu-contract`, whose default resolves inside the
   `cross-build-policy.yml` checkout — the pinned trusted base — because
   asking the contract file to certify itself from the pull request's tree is
   the defect being closed. The build image, both baseline smoke images, and
   the protoc archive digest are compared for exact equality (an unqualified
   Docker Hub reference, so equality also refuses a registry-host prefix and a
   renamed repository). The protoc version, archive name (Linux/x86_64 host
   architecture), and full GitHub release URL must equal the shared Cross/GNU
   identity; a matching checksum alone cannot admit a mismatched URL or version.

A deliberate image or protoc bump is consequently a direct-to-`main`
predecessor: the constants in `verify_cross_build_policy.py`, the producer
`env:` block, and the TOML all move in one commit. The policy's `--self-test`
drives both halves with fixtures: a producer missing the pins or the
credential-free checkout, and a contract file with a substituted digest,
registry, repository, protoc host, or smoke image.

##### Admitted workflow-directory job SHA-256 generation transitions

The `CI_JOB_GENERATION_TRANSITIONS` table above only reaches `ci.yml`, which
has its own dedicated comparison. Every other workflow is compared by the
generic directory scan, where a Cross-flagged job carries a whole-job
`job:<name>:<digest>` surface — so even a benign edit inside such a job moves
its surface and is refused. `WORKFLOW_DIRECTORY_JOB_GENERATION_TRANSITIONS` in
`.github/scripts/verify_cross_build_policy.py` admits exact retired→adopted
pairs for those jobs, keyed by the workflow filename AND the job name.

The table is currently **empty**. Its retired entries:

- Issue #7405's `gateways-protocol-benchmark.yml` `benchmark` pair
  (`70b612bb967eda2827bcc5708133a30c27508be6ffd581e82150d8be5bde3ec8` →
  `2e12a83bd3541987b20799a4bca524a336021790f38781c4ab5dee8bd65bbc67`), landed
  by #7411, which matches the `skip_protocols`, `skip_payload_sizes` and
  `skip_gateways` dispatch inputs and the competitor image pre-pull list as
  whole space-delimited tokens with `case` instead of `grep -qw` (`grep -w`
  treats `-` as a word boundary, so skipping `udp-dtls` also skipped `udp`).
  It was retired once its pin-normalized destination was main's live job.
- PR #7400's `gateways-protocol-benchmark.yml` `benchmark` pair
  (`4c2b4900fec25e45a2af4330dfe66d3ac4ce530f445f061d642de460561c3008` →
  `70b612bb967eda2827bcc5708133a30c27508be6ffd581e82150d8be5bde3ec8`), which
  dropped the job's BuildKit `cache-to: type=gha,mode=max` export and the
  buildx step that existed only for it (the exported builder layers were
  4.2 GB of the 10 GB Actions cache and sent the Rust CI caches cold). It was
  retired once its pin-normalized destination was main's live job.
- Two `coverage.yml` `coverage-merge` pairs: PR #3917's (issue #3907), retired
  after #3917 merged and a later action-pin bump moved the job off that
  digest, and PR #6958's 45 → 75-minute timeout pair, retired once the
  75-minute job was main's.

A future entry follows the same rules: each digest is the SHA-256 of
`extract_job_block` text, both ends are exact, the binding includes the
filename and job name, the move is one-way, and on the exact admitted pair
only that job's `job:<name>:*` surfaces are withheld — an explicit Cross
surface anywhere else in the same file, or any other revision pair of the
named job, is scanned as before. RETIREMENT IS MANDATORY: once each
destination is on `main`, delete that tuple.

##### Admitted local-action generation transitions

Once Cross-sensitive, a local composite action is compared by whole-file
digest. `LOCAL_ACTION_GENERATION_TRANSITIONS` admits exact, path-bound, one-way
retired→adopted pairs for those files; the candidate supplies no digest,
allowlist, or fallback, and a dest-to-dest rewrite, a one-byte drift, or any
other path is scanned as an ordinary Cross surface change.

The table is currently **empty**, and the self-test pins it that way. Its
retired entries were all for `.github/actions/setup-rust-ci/action.yml`:

- the two-step chain from PR #3889's landed file
  (`fc4e41818dffdea880c057c8dfa0881a629cd01c917b43f69a9f2e5e9bd90dda`) to the
  cache-budget generation
  (`b6ca6315ff9f2a206c1011b6b0166de3a340370fd75bf3e9cffe41e872008924`) and then
  to PR #3911's rebased destination
  (`219187bdb0366d929577e67f48947b8c1096998dd7e04eafdffdb53dc3faa925`). The
  file has since moved past both destinations on `main`.
- issue #6573's BoringCache-retirement pair, whose pin-normalized destination
  (`e52e897637ce12e001ba7b3abb83d9c6d1e1edce20fcd1f3b78adbd633194b99`) is
  main's live file.

RETIREMENT IS MANDATORY: once each destination is on `main`, delete that tuple.

#### 8. Linux CI Image

Only a push to main runs `main-linux-image`, after the Tests aggregate. It uses
the existing runtime packaging action with a pinned Debian 13 distroless base,
smokes the gateway version and CNI VERSION command, and uploads an image tarball.
It has read-only GitHub permissions and performs no registry login or push.
Production container smoke jobs also use `CARGO_PROFILE=pr-build`; they still
exercise the real Dockerfile runtime stages, distroless boundaries, eBPF ELF,
and capture tools. Dockerfile defaults remain `CARGO_PROFILE=release`, including
the existing ARM64 thin-LTO override needed to fit the hosted runner.

## Release Pipeline (release.yml)

The Release pipeline creates official releases when a version tag is pushed. It
first verifies that the tag is exactly `v` followed by the `[package]` version
from `Cargo.toml`. It then resolves the tag to its target commit and runs
`validate-release-sha`, which enforces the complete publish-blocking required-check
set (`.github/required-publication-checks.json`; see
[Publish-blocking required checks](#publish-blocking-required-checks)) for that
exact SHA before any release binary or image job starts. A version mismatch fails
immediately, and every build and publishing job depends transitively on this
guard.

A change to the protected publication-gate surfaces cannot itself be a release
commit: its own PR head's Trusted Cross Build Policy run fails by design, and a
policy override cannot turn that failure into successful release evidence.
After the reviewed policy change lands, cut the release from a later PR merged
with **Create a merge commit**, whose PR head has successful trusted-policy
evidence and whose merge commit has all exact-SHA publication checks.

Release runs use the shared `production-release` concurrency group with
`cancel-in-progress: false`. One production release runs at a time because
version releases update shared major/minor image aliases; GitHub retains only
one pending run, so start releases sequentially.

### Trigger

Push a tag matching the pattern `v*`:

```bash
# Create and push tag
git tag v0.2.0
git push origin v0.2.0
```

### Validate Release Version Job

**Runs**: `ubuntu-26.04`

Extracts the `[package]` version from `Cargo.toml` and requires
`GITHUB_REF_NAME` to equal `v${CARGO_VERSION}`. A mismatch produces a clear
workflow error and stops the release before CI polling, builds, registry pushes,
or GitHub Release creation. The guard adds no secrets or elevated permissions.

### Validate Release SHA Job

**Runs**: `ubuntu-26.04`

Validates that the tag name matches the release pattern, that the tag target
resolves to a commit, and that the commit is an ancestor of `origin/main`. It
then runs `.github/scripts/verify_publication_gate.py --enforce release` over
the COMPLETE canonical inventory
(`.github/required-publication-checks.json`; see
[Publish-blocking required checks](#publish-blocking-required-checks)), which is
the same inventory `release-dispatch.yml` checks before creating the tag.

Every inventoried required check must be successful for the exact tag target
under canonical workflow identity, the expected event, and the expected branch.
Manual workflow dispatches do not satisfy this gate. Push-based workflows are
queried on their file workflow endpoints; PR-head policy runs use the
repository-wide listing and authenticate file or ruleset-required identity as
described in [Publish-blocking required checks](#publish-blocking-required-checks).
`Tests` is bound to the named
GitHub Actions check run owned by each canonical `ci.yml` push run, so failures
in later jobs of that run (such as the main image packaging) do not replace the
`Tests` result. The job holds only
`actions: read`, `checks: read`, and `contents: read`, waits for still-running
or transiently unreadable state, and fails closed at its deadline rather than
publishing anything on an unproven result.

### Release Build Job

**Runs**: `ubuntu-26.04`, `macos-15`, `windows-latest` (four-target matrix;
`x86_64-apple-darwin` cross-compiles on the ARM64 `macos-15` runner) plus
`ubuntu-24.04` (the isolated Linux ARM64 job, `build-release-arm64-cross`)

Depends on `Validate release SHA`, then builds optimized release binaries for all target platforms:

**Targets**:
- `x86_64-unknown-linux-gnu` - Linux x86_64
- `aarch64-unknown-linux-gnu` - Linux ARM64
- `x86_64-apple-darwin` - macOS x86_64
- `aarch64-apple-darwin` - macOS ARM64 (Apple Silicon)
- `x86_64-pc-windows-msvc` - Windows x86_64

**Build Process**:
1. Checkout code at tag commit
2. Install Rust toolchain with target
3. macOS and Windows: install protobuf compiler plus platform prerequisites (Windows NASM) and `cargo build --locked --features cloud-secrets --release --target <triple> --bin ferrum-edge --timings` on the runner (building only `ferrum-edge`, not the Linux-only `ferrum-cni` binary). The x86_64 GNU cell is excluded from that step (`matrix.target != 'x86_64-unknown-linux-gnu'`) and instead runs `.github/scripts/build_linux_gnu_sysroot.sh`, which builds `ferrum-edge` and `ferrum-cni` inside a digest-pinned AlmaLinux 8.10 sysroot (glibc 2.28) with `LIBZ_SYS_STATIC=1`, a checksum-pinned `protoc`, `clang-devel` plus a pinned `LIBCLANG_PATH=/usr/lib64` (bindgen build scripts such as `zstd-sys` abort without a `libclang.so*`, and the builder fails closed if one is not present), empty `RUSTFLAGS` and `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS` so the workspace mold rustflags cannot apply, `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc`, and `CARGO_TARGET_DIR=/src/target/linux-gnu-sysroot` so native runner caches cannot contaminate the pinned link. dnf compiler/linker packages are unpinned against the live AlmaLinux 8.10 repo (GPG-signed; pinning NVRs would break on security-update rotations); the ABI scanner is the fail-closed bound on the published `DT_NEEDED` / GLIBC version-need set. Only the two regular, non-symlink binaries are then copied to the canonical `target/x86_64-unknown-linux-gnu/release/` paths. The declared runtime floor is GLIBC_2.34; `libgcc_s.so.1` and `libz.so.1` are the only non-glibc dynamic libraries the gate allows. The scanner also rejects a `DT_RPATH`/`DT_RUNPATH` and an `e_machine` that does not match the advertised `*-x86_64` / `*-aarch64` asset (or `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu` path).
4. Generate SHA256 checksum
5. x86_64 GNU only: re-verify the `.sha256` sidecars, then ABI-scan and smoke `release-assets/ferrum-edge-linux-x86_64` and `release-assets/ferrum-cni-linux-x86_64` — the exact staged bytes, before they are uploaded
6. Upload artifact

**No restored dependency cache.** `build-release-binaries` never restores a
GitHub Actions cache (`Swatinem/rust-cache` or `actions/cache`) and does not
wrap `rustc` in `sccache`, so every release binary is compiled cold from the
tagged source and its pinned dependencies. A cache entry written by any other
workflow cannot reach a published binary.

**One producer, one artifact identity.** The sysroot bytes are copied by the
job's own `Copy binary` step into `release-assets/`, checksummed there,
scanned and smoked there, and uploaded from there as
`release-binaries-x86_64-unknown-linux-gnu`. `create-release`, the `.sha256`
sidecars published in the release notes, the `docker` image build context,
`docker-manifest`, and the Cosign/attestation jobs all consume that same
artifact. There is no second build, so nothing can be verified that was not
published. If the ABI gate fails, the artifact is never uploaded and every
downstream job fails closed with it.

**GNU ABI gate** (`verify-linux-gnu-abi-aarch64`, versioned release path):
- ARM64 only. The x86_64 GNU floor is enforced inside `build-release-binaries` before its artifact exists.
- Downloads the trusted `release-binaries-aarch64-unknown-linux-gnu` artifact on `ubuntu-26.04-arm`, re-checks its SHA-256 sidecars, and scans the published bytes — it never rebuilds them
- Rejects GLIBC symbols above 2.34, unexpected `DT_NEEDED` entries, a `DT_RPATH`/`DT_RUNPATH`, and an ELF `e_machine` that does not match the advertised `*-x86_64` / `*-aarch64` asset
- Smokes both binaries and their operator commands (`ferrum-edge version --json` / `validate` / `run` + `health`; `ferrum-cni VERSION` / `install` / `uninstall` / ADD / CHECK / DEL) on digest-pinned AlmaLinux 9.4 (the GLIBC_2.34 floor) and Ubuntu 22.04 via `bash .github/scripts/smoke_linux_gnu_baseline.sh`
- `linux-gnu-abi-release-gate` joins `create-release` with this job (`if: always()`). The ARM64 producer and `create-release.needs` are both frozen by trusted Cross policy, so the ARM64 scan can only join after publication; the gate fails the workflow and deletes the GitHub Release if that job did not succeed. Checksums, Cosign signatures, and container publish jobs are unchanged: the retraction does not delete published `:vX.Y.Z` image tags.

### Create Release Job

**Depends On**: Release Build Job, Docker Manifest Job, Docker eBPF Manifest
Job, and Docker eBPF Tools Manifest Job

Creates a GitHub Release with all binaries and checksums after the versioned
Docker manifests have been pushed. Durable release publication still fails
closed on attestation: `release-attestation-gate` requires
`attest-release-images` to succeed and deletes the GitHub Release if
attestation verification fails. Trusted Cross freezes `create-release.needs`,
so attestation cannot be added there directly. The Linux GNU ABI contract
does not need that shape for x86_64: the GLIBC_2.34 floor (AlmaLinux 8.10
sysroot, `libgcc_s.so.1` / `libz.so.1` allowlist) is proven inside
`build-release-binaries` on the staged, checksummed assets before they are
uploaded, so an unverified x86_64 artifact never reaches publication at all.
Only ARM64, whose producer and consumer `needs` are both frozen, is joined
after the fact: `linux-gnu-abi-release-gate` requires
`verify-linux-gnu-abi-aarch64` and deletes the GitHub Release if it did not
succeed. The former main-path `linux-gnu-abi-latest-gate` and moving prerelease
publication are no longer part of CI. The `latest` GitHub prerelease and its
binaries are not refreshed; only the `latest` container tag moves again, from
`main-latest-image.yml` (see [Main latest image](#main-latest-image)).

**Release Content**:
1. Release title: Version tag (e.g., `v0.2.0`)
2. Release description: Generated release notes including:
   - List of binary platforms
   - SHA256 checksums for verification
   - Download instructions
3. Attachments: All platform-specific gateway binaries, plus Linux `ferrum-cni` binaries for manual CNI installs

**Release Notes Example**:
````markdown
# Release v0.2.0

## Binaries

Pre-built binaries for all supported platforms:

| Platform | Binary |
|----------|--------|
| Linux x86_64 | `ferrum-edge-linux-x86_64` |
| Linux x86_64 CNI plugin | `ferrum-cni-linux-x86_64` |
| Linux ARM64 | `ferrum-edge-linux-aarch64` |
| Linux ARM64 CNI plugin | `ferrum-cni-linux-aarch64` |
| macOS x86_64 | `ferrum-edge-macos-x86_64` |
| macOS ARM64 (Apple Silicon) | `ferrum-edge-macos-aarch64` |
| Windows x86_64 | `ferrum-edge-windows-x86_64.exe` |

## Docker

```bash
docker pull ferrumedge/ferrum-edge:v0.2.0
docker pull ghcr.io/ferrum-edge/ferrum-edge:v0.2.0
```

## Checksums

Verify the integrity of downloaded binaries:

```
abc123... ferrum-edge-linux-x86_64
def456... ferrum-edge-linux-aarch64
...
```

## Usage

Download the binary for your platform and make it executable:

```bash
chmod +x ferrum-edge-linux-x86_64
FERRUM_MODE=file FERRUM_FILE_CONFIG_PATH=config.yaml ./ferrum-edge-linux-x86_64 run
```
````

## Process supervision

Shipping profiles (`release`, `ci-release`, and `max-perf`) set
`panic = "abort"` (issue #4166). A panic anywhere in the process — including a
background poller, accept loop, or notification callback — terminates the
gateway immediately. There is no in-process panic recovery in shipping
binaries.

Run `ferrum-edge` under a process supervisor (systemd, Kubernetes
`restartPolicy`, or equivalent) so the host restarts the process. Background-task
supervisors still restart on non-panic unexpected exits (I/O errors, unexpected
completion, cancellation) and keep serving last-known-good config where that
policy already exists.

Dev, test, and `pr-build` keep `panic = "unwind"` so the suite can observe
`JoinError::is_panic()`. Those panic-recovery tests do not represent shipping
behavior. See [docs/deliberate_decisions.md](deliberate_decisions.md) and
`tests/unit/gateway_core/build_profile_panic_strategy_tests.rs`.

## How Releases Work

### Version Management

**Current Version**: Defined in `Cargo.toml`

```toml
[package]
name = "ferrum-edge"
version = "<version>"
```

**Release Process**:
1. Record notable changes in `CHANGELOG.md` under `Unreleased`
2. Update `Cargo.toml` version to the intended release version before tagging,
   and set `openapi.yaml` `info.version` to the same value (the admin API is
   versioned with the crate; the `openapi_info_version_matches_crate_version`
   unit test fails when the two differ)
3. Tag: `git tag v<version>` (matching the new version exactly)
4. Release: GitHub Actions automatically builds and publishes

Any breaking change to configuration shapes, environment variables, schema,
defaults, or other user-facing behavior must add an `Unreleased` changelog entry
in the same pull request. Release preparation moves those entries under the new
version heading. From 1.0.0 onward, such a change must also follow the SemVer
and deprecation rules in [support_policy.md](support_policy.md).

### Version Numbering

Follow semantic versioning:

- **MAJOR.MINOR.PATCH** (e.g., `1.2.3`)
- **v** prefix for tags (e.g., `v1.2.3`)
- **Examples**:
  - `v0.1.0` - Initial release
  - `v0.2.0` - Minor feature addition
  - `v0.2.1` - Bug fix
  - `v1.0.0` - Major release

### Git Tag Naming

Always use `v` prefix and match `Cargo.toml` version:

```bash
# Correct
git tag v0.2.0   # matches Cargo.toml version = "0.2.0"

# Incorrect (won't trigger release)
git tag 0.2.0
git tag release-0.2.0

# Incorrect (workflow fails because Cargo.toml still says 0.2.0)
git tag v0.3.0
```

## Creating a New Release

### Prerequisites

- Modify `Cargo.toml` with new version, and `openapi.yaml` `info.version` to match
- Move the relevant `CHANGELOG.md` entries from `Unreleased` to the new version heading
- All ten publish-blocking required checks green for the exact `main` commit
  that will be tagged
- GitHub repo with Actions enabled
- Write permission to repository

### Step-by-Step

1. Update the package version and changelog in a PR, then use **Create a merge
   commit** and wait for the main validation checks. The publication gate binds
   the release commit's second parent to the associated PR head; squash and
   rebase merges cannot satisfy that check. Do not tag an unvalidated direct
   push. If the version PR was squash-merged, land a follow-up PR with a merge
   commit and validate that main commit before releasing. If a PR changes the
   protected publication-gate surfaces, its own trusted-policy run fails by
   design; release from a later merge-commit PR with successful evidence.
2. In Actions, select **Start Production Release**, choose branch **main**, and
   enter the new stable version tag matching Cargo.toml, for example `v1.2.3`.
   The CLI equivalent is:

   ```bash
   gh workflow run release-dispatch.yml --ref main -f version=v1.2.3
   ```

3. The action pins the selected main SHA, validates all ten product checks, and
   creates that version tag. Later main commits do not change its target.
4. Follow the separate **Release** workflow for production build and publishing
   completion. The dispatcher finishing means tag creation succeeded, not that
   all binaries and images have finished building.
5. Verify the release, image signatures, and checksums. If production building
   fails after tag creation, rerun the failed **Release** jobs. Never delete or
   move the immutable tag; re-running the dispatcher with an existing tag fails.

Configure `RELEASE_TAG_TOKEN` before using the dispatcher. Use a dedicated,
repository-scoped token with Contents write permission from the principal
allowed by the **Release tag creation principal** ruleset. GitHub's ordinary
`GITHUB_TOKEN` cannot substitute: its tag pushes do not start another workflow.
The tag token is exposed only to the create-tag job, which checks out no code.
Existing Docker Hub credentials remain necessary only for production publishing.

### Alternative: Manual Release Creation

**Prefer the canonical pipeline.** Fix the cause and re-run the failed jobs of
the tag's `release.yml` run (or re-run the whole run). That rebuilds every
asset in the pinned environments and repeats the GNU ABI and baseline-smoke
gates. Assemble a release by hand only when the workflow itself cannot run, and
then reproduce its contract exactly: a successful `cargo build` plus a matching
checksum does **not** prove the advertised glibc floor, because a Linux binary
built directly on a newer host can require a newer glibc than Ferrum supports.

Before building on each host, complete the
[one-time bootstrap](../CONTRIBUTING.md#one-time-local-bootstrap), including its platform
requirements or explicit wrapper/system-linker fallback, and check out the
exact release commit:

```bash
git fetch --tags origin
git checkout --detach v0.2.0
git rev-parse 'v0.2.0^{commit}'   # must equal the commit the tag workflow validated

# Linux x86_64 (x86_64 Linux host with Docker): build ferrum-edge AND ferrum-cni
# inside the digest-pinned GNU sysroot, never with a plain host `cargo build`.
# Copy LINUX_GNU_SYSROOT_IMAGE and LINUX_GNU_PROTOC_SHA256 from the `env:` block
# of build-release-binaries in .github/workflows/release.yml at this commit.
python3 -I .github/scripts/verify_linux_gnu_abi.py --self-test
python3 -I .github/scripts/verify_linux_gnu_abi.py --check-contract
python3 -I .github/scripts/smoke_linux_gnu_baseline.py --self-test
LINUX_GNU_TARGET=x86_64-unknown-linux-gnu \
LINUX_GNU_FEATURES=cloud-secrets \
LINUX_GNU_PROFILE=release \
LINUX_GNU_SYSROOT_IMAGE='<from release.yml>' \
LINUX_GNU_PROTOC_SHA256='<from release.yml>' \
  bash .github/scripts/build_linux_gnu_sysroot.sh

# Linux ARM64: install the pinned Cross 0.2.5 binary and run the complete
# command from build-release-arm64-cross in .github/workflows/release.yml
# (including its revalidation and `env -i` block). Do not substitute an
# unpinned `cargo install cross` or an inherited environment. It produces both
# target/aarch64-unknown-linux-gnu/release/ferrum-edge and .../ferrum-cni.

# On a macOS host (install protoc first). Set the same deployment targets as
# release.yml: without them cc-rs/cmake-built C code targets the host SDK
# version, not the advertised macOS floor.
MACOSX_DEPLOYMENT_TARGET=10.12 \
  cargo build --locked --features cloud-secrets --release --target x86_64-apple-darwin
MACOSX_DEPLOYMENT_TARGET=11.0 \
  cargo build --locked --features cloud-secrets --release --target aarch64-apple-darwin

# On a Windows host (protoc and NASM in PATH):
cargo build --locked --features cloud-secrets --release --target x86_64-pc-windows-msvc

# Stage all seven platform-suffixed assets, matching CI asset names. Run these
# POSIX staging commands from one checkout after copying in the built
# artifacts from the Linux, macOS, and Windows hosts.
mkdir -p dist
cp target/x86_64-unknown-linux-gnu/release/ferrum-edge dist/ferrum-edge-linux-x86_64
cp target/x86_64-unknown-linux-gnu/release/ferrum-cni dist/ferrum-cni-linux-x86_64
cp target/aarch64-unknown-linux-gnu/release/ferrum-edge dist/ferrum-edge-linux-aarch64
cp target/aarch64-unknown-linux-gnu/release/ferrum-cni dist/ferrum-cni-linux-aarch64
cp target/x86_64-apple-darwin/release/ferrum-edge dist/ferrum-edge-macos-x86_64
cp target/aarch64-apple-darwin/release/ferrum-edge dist/ferrum-edge-macos-aarch64
cp target/x86_64-pc-windows-msvc/release/ferrum-edge.exe dist/ferrum-edge-windows-x86_64.exe

# Generate the seven per-asset checksums, matching CI release assets.
(cd dist && for asset in \
  ferrum-edge-linux-x86_64 \
  ferrum-cni-linux-x86_64 \
  ferrum-edge-linux-aarch64 \
  ferrum-cni-linux-aarch64 \
  ferrum-edge-macos-x86_64 \
  ferrum-edge-macos-aarch64 \
  ferrum-edge-windows-x86_64.exe
do
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$asset" > "$asset.sha256"
  else
    shasum -a 256 "$asset" > "$asset.sha256"
  fi
done)

# Gate the exact staged Linux bytes the way the workflow does, before upload.
# Each block runs under `set -euo pipefail`, so any failed check stops it, and
# only a fully passing block writes its marker file under gates/. Copy both
# marker files to the publishing checkout; the upload step refuses without them.
# x86_64 on an x86_64 Linux host with Docker (copy the LINUX_GNU_SMOKE_* image
# pins from release.yml into the environment, as for the build step):
bash -euo pipefail -c '
  (cd dist && sha256sum -c ferrum-edge-linux-x86_64.sha256 ferrum-cni-linux-x86_64.sha256)
  python3 -I .github/scripts/verify_linux_gnu_abi.py \
    dist/ferrum-edge-linux-x86_64 dist/ferrum-cni-linux-x86_64
  bash .github/scripts/smoke_linux_gnu_baseline.sh \
    --edge dist/ferrum-edge-linux-x86_64 --cni dist/ferrum-cni-linux-x86_64
  mkdir -p gates && sha256sum dist/ferrum-edge-linux-x86_64 dist/ferrum-cni-linux-x86_64 > gates/x86_64.ok'
# ARM64 on an arm64 Linux host with Docker (the workflow uses ubuntu-26.04-arm):
bash -euo pipefail -c '
  (cd dist && sha256sum -c ferrum-edge-linux-aarch64.sha256 ferrum-cni-linux-aarch64.sha256)
  python3 -I .github/scripts/verify_linux_gnu_abi.py \
    dist/ferrum-edge-linux-aarch64 dist/ferrum-cni-linux-aarch64
  bash .github/scripts/smoke_linux_gnu_baseline.sh \
    --edge dist/ferrum-edge-linux-aarch64 --cni dist/ferrum-cni-linux-aarch64
  mkdir -p gates && sha256sum dist/ferrum-edge-linux-aarch64 dist/ferrum-cni-linux-aarch64 > gates/aarch64.ok'

# Upload from the publishing checkout on a Linux host (GNU coreutils
# `sha256sum` verifies the gate markers). This one shell verifies both gate
# markers against the staged bytes, requires dist/ to hold exactly the seven
# binaries and their seven verified .sha256 sidecars, and only then uploads,
# so any failed check exits before `gh release create` runs.
bash -euo pipefail -c '
  sha256sum -c gates/x86_64.ok gates/aarch64.ok
  cd dist
  expected="ferrum-cni-linux-aarch64 ferrum-cni-linux-x86_64 ferrum-edge-linux-aarch64 ferrum-edge-linux-x86_64 ferrum-edge-macos-aarch64 ferrum-edge-macos-x86_64 ferrum-edge-windows-x86_64.exe"
  want=$(for a in $expected; do printf "%s\n%s.sha256\n" "$a" "$a"; done | LC_ALL=C sort)
  have=$(ls -1 | LC_ALL=C sort)
  [ "$want" = "$have" ] || { echo "dist/ does not hold exactly the 14 release files" >&2; exit 1; }
  for a in $expected; do
    if command -v sha256sum >/dev/null 2>&1; then sha256sum -c "$a.sha256"; else shasum -a 256 -c "$a.sha256"; fi
  done
  cd ..
  gh release create v0.2.0 \
    dist/ferrum-edge-* dist/ferrum-cni-* \
    --title "Release v0.2.0" \
    --generate-notes'
```

This manual GitHub Release fallback only recreates release assets. If the tag workflow also failed before Docker publishing completed, rerun/fix the release workflow or manually publish the Docker Hub and GHCR images before treating the version release as complete.
Generated notes are acceptable for this fallback, but they do not include the workflow's curated Docker pull and checksum sections.

## Binaries and Downloads

### GitHub Releases Page

All released binaries available at:
```
https://github.com/ferrum-edge/ferrum-edge/releases
```

### Download a Versioned Release

Published gateway binaries use raw asset names such as `ferrum-edge-linux-x86_64` with adjacent `.sha256` sidecars. Pin an explicit published version tag such as `v1.2.3`. Do not rely on GitHub's `/releases/latest` redirect or the `releases/latest` API endpoint for a prerelease tag.

```bash
# Using GitHub CLI (choose an existing published version)
TAG=v1.2.3
gh release download --repo ferrum-edge/ferrum-edge "$TAG" -p 'ferrum-edge-linux-x86_64*'
sha256sum -c ferrum-edge-linux-x86_64.sha256
chmod +x ferrum-edge-linux-x86_64

# Using curl
set -euo pipefail
TAG=v1.2.3  # replace with an existing published version
BASE="https://github.com/ferrum-edge/ferrum-edge/releases/download/${TAG}"
curl -fsSLO "${BASE}/ferrum-edge-linux-x86_64"
curl -fsSLO "${BASE}/ferrum-edge-linux-x86_64.sha256"
sha256sum -c ferrum-edge-linux-x86_64.sha256
chmod +x ferrum-edge-linux-x86_64
```

### Platform-Specific Binaries

**Linux x86_64** (Intel/AMD 64-bit)
```bash
gh release download v0.2.0 -p "ferrum-edge-linux-x86_64"
chmod +x ferrum-edge-linux-x86_64
./ferrum-edge-linux-x86_64 run
```

**Linux ARM64** (ARM 64-bit, Graviton, etc.)
```bash
gh release download v0.2.0 -p "ferrum-edge-linux-aarch64"
chmod +x ferrum-edge-linux-aarch64
./ferrum-edge-linux-aarch64 run
```

**macOS x86_64** (Intel Macs)
```bash
gh release download v0.2.0 -p "ferrum-edge-macos-x86_64"
chmod +x ferrum-edge-macos-x86_64
./ferrum-edge-macos-x86_64 run
```

**macOS ARM64** (Apple Silicon M1/M2/M3)
```bash
gh release download v0.2.0 -p "ferrum-edge-macos-aarch64"
chmod +x ferrum-edge-macos-aarch64
./ferrum-edge-macos-aarch64 run
```

**Windows x86_64** (Intel/AMD 64-bit)
```powershell
gh release download v0.2.0 -p "ferrum-edge-windows-x86_64.exe"
./ferrum-edge-windows-x86_64.exe run
```

### Checksum Verification

Always verify binary integrity using SHA256:

```bash
# Download release files
gh release download v0.2.0

# Verify checksums
sha256sum -c *.sha256

# Expected output:
# ferrum-cni-linux-aarch64: OK
# ferrum-cni-linux-x86_64: OK
# ferrum-edge-linux-x86_64: OK
# ferrum-edge-linux-aarch64: OK
# ferrum-edge-macos-x86_64: OK
# ferrum-edge-macos-aarch64: OK
# ferrum-edge-windows-x86_64.exe: OK
```

### Docker Images

Pre-built Docker images are published to Docker Hub and GitHub Container Registry by the version-tag production workflow. Docker Hub credentials must be configured before those publish workflows run:

```bash
docker pull ferrumedge/ferrum-edge:v1.2.3
docker pull ferrumedge/ferrum-edge:1.2.3
docker pull ferrumedge/ferrum-edge:1.2

docker pull ghcr.io/ferrum-edge/ferrum-edge:v1.2.3
docker pull ghcr.io/ferrum-edge/ferrum-edge:1.2.3
docker pull ghcr.io/ferrum-edge/ferrum-edge:1.2
```

The `latest` container tag follows `main` (owner decision 2026-09-28, reversing
the 2026-09-19 retirement): it moves forward to the newest `main` commit whose
push CI passed and whose image was then built, signed, and verified, and never
moves backwards. It trails `main` by at least one image build, and it may skip
intermediate commits: publisher runs are serialized and only the newest waiting
commit is built. It is a moving development channel, not a release: it may
carry unreleased and breaking changes, and is not a supported upgrade or
security-update channel. Each commit that is built also gets a
`main-<40-character-sha>` tag, built once and reused on re-runs; a skipped
commit gets none. Versioned releases never move `latest`, and the `latest`
publisher never touches version tags. An image reference without a tag
implicitly selects `latest`.

For production, pin a completed published version (`vX.Y.Z` or `X.Y.Z`) or an
image digest. The `X.Y` alias is published by the version-tag workflow and moves
within that release series, so use `vX.Y.Z`, `X.Y.Z`, or a digest when
reproducibility matters. The mesh injector is unchanged:
`FERRUM_INJECTOR_SIDECAR_IMAGE` still refuses a `latest` (or untagged) image.

The `anonymous-pull-smoke` job runs in `release.yml` after the standard
version manifest is published, with an empty Docker configuration. Docker Hub
and GHCR must both permit anonymous pulls and pass the version smoke; GHCR was
warn-only until its package became public on 2026-10-31. The script's
`--warn-only` mode remains available for manual checks of other registries. The
same script supports manual verification:
`TAG='<published-tag>' && bash scripts/smoke_anonymous_pull.sh "docker.io/ferrumedge/ferrum-edge:${TAG}"` (substituting a published release tag for `<published-tag>`).

The GHCR path is `ghcr.io/${{ github.repository }}` in the workflows, so it auto-tracks the GitHub repository owner/name if the repository is moved or forked. The Docker Hub repo `ferrumedge/ferrum-edge` is hardcoded in `release.yml` and `main-latest-image.yml`; forks must edit that `name=` value (and configure their own `DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN`) before Docker Hub pushes will succeed.

## Image Signatures, SBOMs, and Provenance

`release-sbom-smoke.yml` (see the workflow inventory) re-checks the release SPDX
predicates anonymously against recorded Docker Hub digests. It was built to
diagnose the closed #4856 release failure, whose predicate mismatch
[commit c27e5e55e](https://github.com/ferrum-edge/ferrum-edge/commit/c27e5e55eda97047a35af0bb0fd87fea760dcb82)
fixed. It uses no credentials and does not change the release job described
below.

Every version-tag release signs and attests the final standard, `-ebpf`, and
`-ebpf-tools` multi-architecture image digests in both Docker Hub and GHCR. The
per-platform push-by-digest builds deliberately retain `provenance: false`:
enabling BuildKit provenance there turns each platform output into a manifest
list and breaks the existing `docker buildx imagetools create` assembly
contract. The dedicated `attest-release-images` job instead runs after all three
final manifests exist and:

1. resolves each canonical `vX.Y.Z` / `vX.Y.Z-ebpf` / `vX.Y.Z-ebpf-tools` tag to
   an immutable digest;
2. requires exactly the `linux/amd64` and `linux/arm64` descriptors and verifies
   that Docker Hub and GHCR contain the same per-platform manifests;
3. scans each registry's immutable platform images with the digest-pinned Syft
   image and produces two SPDX JSON inventories for each final manifest;
4. creates SLSA provenance v1 describing the tag, source commit, GitHub Actions
   workflow invocation, final registry repository, and assembled platform
   digests;
5. keylessly signs each immutable final digest and attaches the provenance plus
   both platform SBOMs with Cosign; and
6. verifies the Fulcio identity and GitHub OIDC claims, transparency-log-backed
   signature, provenance type and source commit, attestation subject digest,
   and at least two non-empty SPDX predicates.

`create-release` depends on all three manifest jobs, so the GitHub Release —
whose notes advertise all three tag families — cannot publish unless every
advertised manifest exists. It deliberately does **not** depend on
`attest-release-images`: adding that edge would let a signing failure leave the
binaries unpublished as well, and the trusted contract rejects it. The
`release-attestation-gate` job instead joins `create-release` with
`attest-release-images` under `if: always()`: the release workflow cannot
succeed unless attestation verification succeeded, and a GitHub Release created
before attestation finishes is deleted when attestation fails. That retraction
covers the `-ebpf-tools` family exactly like the other two, because a failure in
any family's resolve/SBOM/sign/verify step fails the whole attestation job.

The `-ebpf-tools` family is a first-class release image family in the trusted
contracts: `DIGEST_ARTIFACT_OWNERS` owns the `docker-ebpf-tools-digest-*`
wildcard and assigns it solely to the `docker-ebpf` job that builds both eBPF
variants from one source tree, and `PUBLISH_ARTIFACT_STEP_CONTRACTS` /
`PUBLISH_CONTROL_CONTRACTS` freeze that job's tools build, digest export and
upload steps together with the whole `docker-ebpf-tools-manifest` job — its
`needs`, its download pattern, its working directory, and every published tag.

The signatures and attestations are stored beside the immutable subject in each
registry; neither registry is treated as a mutable pointer or as a fallback for
the other. Only `attest-release-images` receives `id-token: write`. Its other
permission is `packages: write` for GHCR, while the manifest and release jobs
retain their existing least-privilege grants. The static contract in
`.github/scripts/verify_release_image_attestations.py`, invoked by required CI,
guards these properties and requires all external actions and the Syft runtime
image to remain immutable.

### Consumer verification

Install Cosign 3.x and Docker Buildx, then verify an immutable digest rather
than a tag. Set `IMAGE` to either registry. For the eBPF variants, append
`-ebpf` or `-ebpf-tools` to `IMAGE_TAG`; the signing identity still uses the
release tag because the workflow itself runs at `refs/tags/vX.Y.Z`.

```bash
RELEASE_TAG=v1.2.3
IMAGE=ferrumedge/ferrum-edge
# Alternative registry:
# IMAGE=ghcr.io/ferrum-edge/ferrum-edge
IMAGE_TAG="$RELEASE_TAG"
# eBPF variant:
# IMAGE_TAG="${RELEASE_TAG}-ebpf"
# Ambient UDP lifecycle (tools-capable) variant:
# IMAGE_TAG="${RELEASE_TAG}-ebpf-tools"

DIGEST="$(
  docker buildx imagetools inspect \
    "${IMAGE}:${IMAGE_TAG}" \
    --format '{{json .Manifest}}' |
    jq -er '.digest | select(test("^sha256:[0-9a-f]{64}$"))'
)"
IMAGE_REF="${IMAGE}@${DIGEST}"
CERT_IDENTITY="https://github.com/ferrum-edge/ferrum-edge/.github/workflows/release.yml@refs/tags/${RELEASE_TAG}"
OIDC_ISSUER="https://token.actions.githubusercontent.com"

cosign verify \
  --certificate-identity "$CERT_IDENTITY" \
  --certificate-oidc-issuer "$OIDC_ISSUER" \
  "$IMAGE_REF"
```

Verify SLSA provenance and require its authenticated statement to name the
expected manifest digest:

```bash
EXPECTED_SHA256="${DIGEST#sha256:}"
cosign verify-attestation \
  --certificate-identity "$CERT_IDENTITY" \
  --certificate-oidc-issuer "$OIDC_ISSUER" \
  --type slsaprovenance1 \
  "$IMAGE_REF" |
  jq -e --arg digest "$EXPECTED_SHA256" '
    [
      .[].payload
      | @base64d
      | fromjson
      | select(.predicateType == "https://slsa.dev/provenance/v1")
      | select(any(.subject[]?; .digest.sha256 == $digest))
    ] | length > 0
  '
```

Verify the SPDX attestations and require both platform inventories to be
non-empty and bound to the same final manifest digest:

```bash
cosign verify-attestation \
  --certificate-identity "$CERT_IDENTITY" \
  --certificate-oidc-issuer "$OIDC_ISSUER" \
  --type spdxjson \
  "$IMAGE_REF" |
  jq -e --arg digest "$EXPECTED_SHA256" '
    [
      .[].payload
      | @base64d
      | fromjson
      | select(any(.subject[]?; .digest.sha256 == $digest))
      | select(.predicate.spdxVersion | startswith("SPDX-"))
      | select(.predicate.packages | type == "array" and length > 0)
    ] | length >= 2
  '
```

To inspect the authenticated predicates after verification, replace the final
`jq` program with:

```jq
.[].payload | @base64d | fromjson | .predicate
```

## Main latest image

`.github/workflows/main-latest-image.yml` implements the owner decision of
2026-09-28: the `latest` tag of `ferrumedge/ferrum-edge` and
`ghcr.io/ferrum-edge/ferrum-edge` moves forward to the newest `main` commit
whose complete push CI succeeded and whose image this workflow then built,
signed, and verified. It is a development channel for evaluation and
integration testing. Pin `vX.Y.Z` or a digest for production;
`FERRUM_INJECTOR_SIDECAR_IMAGE` still refuses `latest`.

**Trigger and gating.** The workflow runs on `workflow_run` for completed CI
runs on `main`. Its first job proceeds only when the triggering run concluded
`success`, was a `push` event on `main` from `.github/workflows/ci.yml`, and
belongs to this repository. A pull request, merge group, manual CI run, fork,
failed or cancelled run publishes nothing. The build fetches exactly
`github.event.workflow_run.head_sha`.

**One publisher at a time; intermediate commits may be skipped.** Every run
that can publish shares one workflow-level concurrency group, keyed on the
repository and the triggering workflow path (plus the event and conclusion, so
a failed or pull-request CI completion lands in a different group and cannot
displace a waiting publisher), with `cancel-in-progress: false`. GitHub then
keeps one running publisher and only the newest waiting one: when a newer
commit's CI succeeds while an older commit is still waiting, the older run is
cancelled before it starts. So `main-<sha>` exists for every commit that gets
built, not for every commit, and `latest` may skip intermediate commits. This
bounds the cost to one from-source build pair at a time, however fast `main`
moves. `resolve` publishes only when the CI-validated SHA is an ancestor of (or
equal to) both the commit that supplied the running workflow definition and the
current head of `main`, read from the GitHub compare API; a commit that was
removed from `main` publishes nothing.

A waiting run is replaced by whichever qualifying run is queued after it, not
necessarily by a newer commit. Re-running an old commit's CI, or re-running the
publisher, queues a run that replaces a waiting newer one. The old run cannot
move `latest` backwards (see below), so `latest` then lags until the next green
merge to `main`.

**`latest` only moves forward.** `promote` moves `latest` only when (a) the
commit is still an ancestor of, or equal to, the current head of `main`, and
(b) the commit that `latest` currently names, read from the
`org.opencontainers.image.revision` label that the build sets, is not newer:
it must be an ancestor of, or equal to, this commit whenever it is itself on
main's history. A missing `latest`, one without a readable revision label (such
as the image left over from the 2026-09-19 retirement), and one whose revision
is not on main's history at all (the compare API reports it diverged from
main's head, or does not know the commit, for example after a history rewrite)
do not block the move; the last case also emits a warning annotation. So a
rewrite of `main` never blocks `latest` forever, and `latest` never moves to a
commit older than the one it names while that commit is on `main`. A compare
`404` counts as "not on main's history" only when it is corroborated: GitHub
reports no common ancestor, or the commits API does not know one of the two
commits either. An uncorroborated `404` fails the run and leaves `latest`
unchanged, so a spurious `404` can never move `latest` backwards. Both checks
run again immediately before each registry's move, in the same step. Because
publishers never overlap, no other run can move `latest` between a check and
the move it guards.

**Re-runs.** When both registries already hold `main-<sha>` and its signature
verifies under this workflow's identity, `resolve` skips `build`, `smoke`,
`manifest`, and signing; `attest` re-verifies the existing digest and `promote`
re-applies the ancestry checks. Re-running CI or the publisher therefore never
pushes a different digest under an existing, signed `main-<sha>`.

**Build.** Each run builds the root `Dockerfile` `runtime` target with
`FEATURES=cloud-secrets` on native `linux/amd64` (`ubuntu-26.04`) and
`linux/arm64` (`ubuntu-26.04-arm`) runners, pushes each platform by digest, and
assembles one multi-arch manifest. BuildKit fetches the source itself from
`https://github.com/ferrum-edge/ferrum-edge.git#<sha>`, so the credentialed
build job never checks out the repository, and `github-token: ""` keeps the job
token out of the build. This is the same distroless runtime base, environment,
entrypoint and labels as the release default image, built the way
`release.yml` builds its `-ebpf` families. The release default image instead
packages the release binaries (x86_64 from the pinned GNU sysroot, ARM64 from
the isolated Cross build); only `release.yml` may produce those, because the
trusted Cross policy forbids a second Cross producer. The `-ebpf` and
`-ebpf-tools` variants are not published from `main`; use a release for those.

**Smoke.** The `smoke` job runs `ferrum-edge version --json` from each pushed
platform image, by digest, on its native runner before `manifest` creates
`main-<sha>`, so an image that cannot start never reaches `main-<sha>` or
`latest`. It pulls the image anonymously from Docker Hub.

**Anonymous Docker Hub reads.** `resolve` (the `main-<sha>` inspect and the
`cosign verify` of an existing image), the Syft scan in `attest`, and `smoke`
(the pull) read Docker Hub anonymously, so the per-IP rate limit applies. Each
read is attempted at most three times with increasing backoff, and is retried
only when it was throttled (`429`), failed with a `5xx`, or was dropped on the
network. Any other failure is handled at once, and exhausted retries fail the
run, so a throttled read never publishes anything; `latest` waits for the next
run.

**Tags.** A run pushes at most two tags per registry: `main-<40-character-sha>`
and `latest`. It never creates or moves `vX.Y.Z`, `X.Y.Z`, `X.Y`, or `-ebpf*`
tags.

**Signing and SBOMs.** `main-<sha>` is pushed first. The `attest` job then
applies the release attestation contract to that digest: both registries must
hold the same `linux/amd64` + `linux/arm64` descriptors, the digest-pinned Syft
image produces one SPDX inventory per platform, SLSA provenance v1 names the
source commit and the CI run that validated it, and Cosign attests and then
signs keylessly. Syft parses the image that the repository built, so it runs
with no credential: its step references no secret or token, it scans the public
Docker Hub image anonymously, and it writes only to its own new output
directory. Because both registries hold identical platform descriptors, the GHCR
attestations reuse the Docker Hub SBOMs. The verify step checks the signature,
provenance, and SBOM attestations under the pinned identity
(`https://github.com/ferrum-edge/ferrum-edge/.github/workflows/main-latest-image.yml@refs/heads/main`),
issuer, repository, ref, and `workflow_run` trigger. It then checks that each
verified reference names its fixed repository and exports only its bare
`sha256:<64 hex>` digest. A full `repo@sha256:` reference must not cross the job
boundary: GitHub withholds a job output that may contain a secret, and the
Docker Hub reference can match the `DOCKERHUB_USERNAME` secret, so it would
reach `promote` empty. `promote` fails before either registry moves when a
digest is missing or malformed, rebuilds each reference from its fixed
repository name (`ferrumedge/ferrum-edge`, `ghcr.io/<owner>/<repo>`), creates
`latest` only from those references, moves Docker Hub first and GHCR second, and
checks each registry's `latest` digest right after its move. A mismatch fails
the run before the next registry moves. The step summary lists each registry's
digest rather than a full reference or repository name, which GitHub could mask
the same way.

The identity pins the workflow **path and ref**
(`main-latest-image.yml@refs/heads/main`), not the workflow file's commit:
verification does not pass `--certificate-github-workflow-sha`. A signature
made by any past revision of this workflow on `main` therefore verifies. That is
deliberate, because a re-run reuses a `main-<sha>` that an earlier revision
signed, and it is sound because every revision of the workflow on `main`
passed the contract below. To bind a signature to one workflow revision, add
`--certificate-github-workflow-sha <workflow commit>` to `cosign verify`.

**Unsigned `main-<sha>` after a failure.** `main-<sha>` is pushed before it is
signed, so a run that fails between `manifest` and signing leaves an unsigned
`main-<sha>` tag behind. `latest` never points at it, and a re-run rebuilds and
replaces it, but until then the tag exists unsigned. Consumers must verify the
signature (below) rather than trust a `main-<sha>` tag.

**Credential isolation.** Repository code and registry credentials never share
a job:

| Job | Checks out or runs repository code | Credentials |
| --- | --- | --- |
| `resolve` | No (GitHub API and registry reads only) | `contents: read` + `packages: read`; GHCR read login; Docker Hub read anonymously |
| `contract` | Checks out the running workflow's commit and runs the verifier with `python3 -I` | `contents: read` only; no secret, no login |
| `build` | No checkout; BuildKit fetches the commit and runs the `Dockerfile` inside its own containers | `contents: read` + `packages: write`, Docker Hub token |
| `smoke` | Runs the built image | `contents: read` only; no secret, no login |
| `manifest`, `promote` | No | `contents: read` + `packages: write`, Docker Hub token |
| `attest` | No (runs only the digest-pinned Syft image, which gets no credential) | `id-token: write` + `packages: write`, Docker Hub token (never passed to Syft) |

`python3 -I` keeps the checkout's `.github/scripts/` off `sys.path` and ignores
`PYTHON*` variables, so a planted module next to the verifier cannot run in its
place. Code running in `contract` could write `$GITHUB_ENV` or `$GITHUB_PATH`,
or leave a process behind, but only within that credential-free job. The
workflow uses the same `DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN` repository
secrets and `GITHUB_TOKEN` as `release.yml`, with no deployment environment
(release uses none). Every action is pinned to the same full commit SHA as in
`release.yml`, and event data reaches shell only through `env:`.

**Contract.** `.github/scripts/verify_main_latest_image_workflow.py` pins all of
the above: trigger, gate conditions, the ancestry helper and every history check
and the corroborated-`404` rule, the reuse rule, the bounded retry of anonymous
Docker Hub reads, the single concurrency group, per-job permissions and `needs`,
downstream conditions that require every needed job to have succeeded, the
credential isolation (no checkout, interpreter, git, repository script, or
built-image run in a credentialed job; no credential in `contract` or `smoke`;
`python3 -I` everywhere; a credential-free, anonymous Syft scan), allowed
secrets (matched case-insensitively), action pins matching release.yml, build
parity and the Git build context, the smoke run, the attest-then-sign order, the
verify step's identity and issuer, the exact tag set per job, the invoked gate
sequence in `promote`, the exact outputs of every job (only bare digests cross
from `attest` into `promote`, and every job output consumed through dot or
bracket access, in any letter case, must be declared), `latest` created only
from references rebuilt from those verified digests, a `promote` summary that
prints only digests (no reference or repository name), and the absence of
version or eBPF tags. Its `--self-test` mutates the checked-in
workflow and requires each regression to be rejected, most of them for their own
specific reason. `verify_required_ci.py` runs both modes, so the required
`Tests` check and `Trusted Policy Candidate` enforce it; the publisher's
credential-free `contract` job also re-runs it from the running workflow's
commit before anything is built or signed. The workflow and its verifier are
CODEOWNERS-protected like `release.yml`.

To verify a `latest` image, resolve it to a digest and verify that digest (not
the tag). The signing identity is the workflow on `refs/heads/main`:

```bash
IMAGE=ferrumedge/ferrum-edge
# Alternative registry:
# IMAGE=ghcr.io/ferrum-edge/ferrum-edge
DIGEST="$(
  docker buildx imagetools inspect "${IMAGE}:latest" --format '{{json .Manifest}}' |
    jq -er '.digest | select(test("^sha256:[0-9a-f]{64}$"))'
)"
cosign verify \
  --certificate-identity "https://github.com/ferrum-edge/ferrum-edge/.github/workflows/main-latest-image.yml@refs/heads/main" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "${IMAGE}@${DIGEST}"
```

The provenance and SBOM checks in [Consumer verification](#consumer-verification)
apply unchanged with that identity. The verified provenance names the source
commit; `docker buildx imagetools inspect "${IMAGE}:main-<sha>"` returns the same
digest.

## GitHub Actions Secrets

Configure secrets for Docker image publishing and releases.

### Accessing Secrets Settings

1. Go to GitHub repository
2. Settings → Secrets and variables → Actions
3. Create new repository secrets

### Required Secrets

#### Docker Registry

Required for pushing Docker Hub images. The workflows unconditionally run the Docker Hub login step on version-tag Docker jobs and on the `main-latest-image.yml` publishing jobs, so missing secrets fail publishing:

- `DOCKERHUB_USERNAME` - Docker Hub username
- `DOCKERHUB_TOKEN` - Docker Hub access token

**Generate Docker Token**:
1. Log in to Docker Hub
2. Account Settings → Security
3. Create new access token
4. Copy token to `DOCKERHUB_TOKEN`

#### Release tagging

- `RELEASE_TAG_TOKEN` - used by `release-dispatch.yml` to push the version tag.
  It must be a user or GitHub App token for the principal permitted to create
  release tags (the **Release tag creation principal** ruleset); tags pushed with
  `GITHUB_TOKEN` do not trigger **Release**. See
  [Creating a New Release](#creating-a-new-release).

For GHCR publishing, the workflows use `GITHUB_TOKEN`. The workflows declare
job-level `permissions: { contents: write }` for release creation,
`permissions: { contents: read, packages: write }` for Docker/GHCR publishing,
and `permissions: { id-token: write, packages: write }` only for release and
`main-latest-image.yml` image signing and attestation. Repository **Settings → Actions → General → Workflow
permissions** must allow read/write access (including `packages: write`) for
those per-job grants to take effect.

Checkouts do not leave that token behind. Every `actions/checkout` step that
does not push sets `persist-credentials: false`. The action's default writes `GITHUB_TOKEN` to a
credentials file under `$RUNNER_TEMP` that the checkout's `.git/config`
includes, where later build steps, build scripts, and tests could read it or
use it through git (#6581). The repository is public, so plain `git fetch` from `origin` needs no
credential. The only `persist-credentials: true` checkouts belong to the
scheduled or manual jobs that push with that token (`base-image-digest-refresh.yml`
and the branch-pruning jobs in `prune-stale-prs.yml`).
`.github/scripts/verify_workflow_permissions.py`, which runs in the `Tests`
aggregate, rejects a checkout that omits the key, in workflows and in local
composite actions under `.github/actions/`. It admits `true` only in a
workflow started solely by `schedule` or `workflow_dispatch`, and refuses
YAML-escaped checkout references. The decision is made on a real YAML parse
(PyYAML's composed node graph, which the verifier requires and fails without):
steps are `jobs.<job>.steps[*]` and `runs.steps[*]`, so text inside a scalar
can never pose as a step, `with:`, or input (#6688). A step is a checkout when
its `uses` names `actions/checkout`, compared case-insensitively. The runner
splits repository references on both `/` and `\` and drops empty segments,
so every repository `uses` must be the canonical `owner/repo[/path]@ref` with
single `/` separators. `actions//checkout@...`, `actions\checkout@...`, and
`.` / `..` segments are refused rather than classified. Each checkout's `with`
must be a block mapping holding one `persist-credentials` whose scalar text is
exactly `false`, plain or quoted. Spellings that differ only in case or
spacing count as the same input, and no `env:` level may set
`INPUT_PERSIST-CREDENTIALS`. Parsing is restricted to documents every reader
agrees on. The verifier refuses anchors, aliases, tags, directives, merge
keys, duplicate keys, multiple documents, and the NEL, LS, PS, and BOM
characters that YAML 1.1 and 1.2 readers split into lines differently. A
line-based reader still runs alongside as spelling policy (block-style literal
`uses`, one complete line per step key), and both must accept.

One set of checkouts still uses the action default. The trusted Cross policy
freezes the bytes of these jobs, so a pull request cannot add the key: the
`create-release`, `docker`, and `docker-ebpf` jobs in `release.yml` (the ARM64
publication dependency contract), the `changes` relevance jobs of the seven
kind-based live suites, and the `ambient-host-udp-live` execution job. The
verifier lists them in `POLICY_FROZEN_CHECKOUT_JOBS`. They change only through
a reviewed policy migration.

### Secret Usage in Workflows

The Docker Hub login steps use:

```yaml
with:
  username: ${{ secrets.DOCKERHUB_USERNAME }}
  password: ${{ secrets.DOCKERHUB_TOKEN }}
```

### Setting Secrets

```bash
# Using GitHub CLI
gh secret set DOCKERHUB_USERNAME --body "your-username"
gh secret set DOCKERHUB_TOKEN --body "your-token"

# Via web UI
1. Settings → Secrets and variables → Actions → New repository secret
2. Name: DOCKERHUB_USERNAME
3. Value: your-username
4. Click "Add secret"
```

## Root Merge Gate Attestation

`root-merge-gate-attestation.yml` lets the single human administrator record
that they independently reviewed one exact PR head: after that review they
dispatch the workflow with matching inputs, and it submits an `APPROVE` review
bound to that head SHA.

**What the live settings enforce today.** The workflow was designed for a
no-bypass `main` ruleset that requires one approval, dismisses stale approvals
on push, requires every review thread to be resolved, and validates the
combined result in a merge queue. The current settings do **not** impose any of
those (see the dated snapshot under
[Required checks and merge queue](#required-checks-and-merge-queue)): the
effective `pull_request` rule requires 0 approvals with stale-review dismissal
and thread resolution off, there is no `merge_queue` rule, and the rulesets have
bypass actors. What is enforced is a pull request plus the nine required hosted
checks. The attestation review is therefore an audit record, not a gate a merge
currently has to pass. The design intent above becomes enforcement only after a
separately reviewed settings change; re-query the APIs before claiming it.

The workflow is not a ruleset bypass either way: it only submits an approval for
**one exact root-reviewed head SHA** and changes no other protection.
`require_last_push_approval` is `false` in the live `pull_request` rule.

### Security and audit contract

| Boundary | Enforcement |
|---|---|
| Trigger surface | `workflow_dispatch` only; no `pull_request`, `pull_request_target`, `merge_group`, `push`, or schedule triggers |
| Trusted workflow copy | Runs only when `github.ref` is `refs/heads/main` in `ferrum-edge/ferrum-edge`; any other ref or repository fails closed |
| Human authorization | `github.actor` and `github.triggering_actor` must both be `jeremyjpj0916`; unauthorized dispatches and reruns fail visibly |
| Permissions | `contents: read` and `pull-requests: write` only |
| Code execution | No checkout and no execution of PR or repository code; GitHub API calls only |
| Input validation | `pr_number` must be a positive integer; `expected_head_sha` must be exactly 40 lowercase hex characters; inputs are never interpolated into shell syntax, paths, or API endpoints before validation |
| PR eligibility | PR must be open, non-draft, target `main`, originate from this repository (not a fork), and its live head SHA must equal `expected_head_sha` |
| Review threads | All review threads are fetched with GraphQL pagination; any unresolved thread, query error, or malformed/missing field fails closed |
| Race safety | Approval is submitted with an explicit `commit_id`; the full PR eligibility validation (open, non-draft, base `main`, same repository, exact head SHA) is re-run immediately before submission so a push or state change between validation and approval cannot approve a newer or ineligible head |
| Actions approval setting | Repository setting `can_approve_pull_request_reviews` (“Allow GitHub Actions to create and approve pull requests”) must remain enabled (it read `true` in the 2026-10-15 snapshot). GitHub’s documented behavior counts enabled Actions reviews toward required approvals, so an attestation would satisfy a future one-approval rule; no such rule is active now, and the #3040 merge-queue exercise that was to prove it against a live queue has no live `merge_queue` rule to run against |
| Concurrency | `root-merge-gate-attestation-<pr_number>` with `cancel-in-progress: false` so overlapping dispatches do not cancel an in-flight attestation |

### Operator inputs

Dispatch the workflow from the `main` branch copy in the Actions UI (or
equivalent API) with:

1. **`pr_number`** — the pull request to attest.
2. **`expected_head_sha`** — the full 40-character lowercase hex SHA of the PR
   head the root orchestrator independently reviewed. It must match the PR's
   current head at dispatch time.

If the PR head moves after review, dispatch again with the new SHA only after
re-reviewing that exact head.

### Audit evidence

Each successful attestation leaves two linked records:

1. **Workflow run** — the Actions run URL shows the authorized actor, inputs,
   and pass/fail outcome.
2. **Pull request review** — a single `APPROVE` review whose body states that
   it is the root merge-gate attestation, repeats the bound head SHA, names the
   authorizing actor, and links the workflow run. The review is bound to
   `commit_id` and does not quote or incorporate PR-authored text.

## Customizing CI/CD

### Adding New Targets

Native targets are listed in two places. In `.github/workflows/ci.yml` the
`build-binaries` matrix is generated by the `binary-matrix` step of the
`ci-plan` job (a Python `builds` list; pull requests build only its first
entry, merge groups build all of them). In `.github/workflows/release.yml`
`build-release-binaries` carries a literal `strategy.matrix.include`. All three
jobs are Cross-sensitive and held to `main`'s own text by the trusted Cross
policy (`.github/scripts/verify_cross_build_policy.py`), so a pull request
cannot add a target to them. A new target is reviewed direct-to-`main` policy
work, or a pull request whose exact job digests the trusted base admits first
(see [Admitted CI job SHA-256 generation transitions](#admitted-ci-job-sha-256-generation-transitions)
and [Published x86_64 GNU producer contract](#published-x86_64-gnu-producer-contract-standing)).

Musl targets need their own toolchain setup. Add `musl-tools` before a native
`cargo build`. Merge-queue compile gates for discarded artifacts live in the
`build-binaries` compile-gate step (`cargo check` on `*-apple-darwin`, linked
`pr-build` elsewhere); do not feed queue outputs into Prepare/Upload. A
Cross-backed target requires a separate isolated invocation job, a complete
Cross configuration allowlist, fixed empty environment, and an updated trusted
verifier contract; do not add an unguarded Cross invocation to the native
matrix.

### Custom Build Flags

Modify build commands in workflows:

```yaml
- name: Build with custom features
  run: cargo build --release --features "cloud-secrets"
```

## Troubleshooting

### Release Not Triggering

**Check**:
- Tag format: a stable `vMAJOR.MINOR.PATCH` that matches `[package].version`
  in `Cargo.toml` (e.g., `v0.2.0`). `release-dispatch.yml` creates only that
  shape. A prerelease-suffixed tag such as `v0.2.0-rc1` pushed by hand is
  rejected: every `release.yml` tag check fails it with "Invalid release tag
  format" before anything is built or published.
- Tag exists: `git tag` lists tags
- Push origin: `git push origin v0.2.0`

```bash
# Verify tag
git tag -l "v*"
git show v0.2.0

# Check the Release workflow's runs (or the repository's Actions tab)
gh run list --workflow release.yml
```

### Build Failures

**Check logs**:
1. Go to GitHub Actions tab
2. Click failing workflow
3. Expand job logs for details

**Common Issues**:
- Build prerequisites: CI installs `protoc` on every OS, `libcurl4-openssl-dev` on Linux, and NASM on Windows. Hosted Ubuntu already provides `cmake`; the Docker builder, FIPS compile jobs, and ARM64 Cross `pre-build` also install `cmake` (Cross additionally installs `libcurl4-openssl-dev`). Local workstations get `cmake` from `scripts/install-build-deps.sh`.
- Missing dependencies: Check `Cargo.toml` and the release Build Process prerequisites above
- Rust version: Workflows use `stable` Rust toolchain

### Docker Push Failing

**Verify secrets**:
```bash
gh secret list
# Should show DOCKERHUB_USERNAME and DOCKERHUB_TOKEN
```

**Test credentials**:
```bash
# Local login test
printf '%s' "$PASSWORD" | docker login -u "$USERNAME" --password-stdin

# Update secrets if needed
gh secret set DOCKERHUB_TOKEN --body "new-token"
```

## CI implementation notes

Design notes and measurements behind specific CI changes.

### Test artifact producer: one test-feature build

`Build Test Artifacts` gates every integration shard, functional shard, the
Redis regression, Vendored Patch Regressions, and Helm Chart. It runs one
`cargo test --no-run` command covering only the targets required by active
downstream consumers (`--test integration_tests --test functional_tests` when
both lanes are active or on `push` to `main`/`workflow_dispatch`;
`--test integration_tests` for integration/vendor-only PRs;
`--test functional_tests` for functional/Redis-only PRs; or the small
default-feature `--test k8s_istio_status_cas_live` target on Helm-only PRs so
the gateway binary stays inside the cached `ci-debug` test-feature graph), then
packages and uploads only the needed nextest archives and binaries from the
already-fresh units.

Removing the separate `cargo build --bin ferrum-edge` / `--bin ferrum-cni` steps
does not change the binaries that ship to consumers:

- **Two feature sets.** Dev-dependencies change the resolved features of
  `tokio` (`test-util`), `rustls` / `rustls-webpki` (`aws-lc-rs`,
  `prefer-post-quantum`), `time`, `rand`, `rcgen`, `num`, `serde_with`, and
  `deranged`. Compare `cargo tree -e normal,build` with
  `cargo tree -e normal,build,dev`. A bin-only build therefore compiled about
  100 dependencies and the whole `ferrum-edge` library in a second feature
  set. The `ci-debug` lane holds only the test-feature set, because Unit Tests
  produces it.
- **Test build wins.** Integration tests need `CARGO_BIN_EXE_*`, so Cargo also
  builds every package bin in the test-feature set and uplifts it to
  `target/debug/`. The archive step ran after the bin-only step and
  overwrote `target/debug/ferrum-edge` and `target/debug/ferrum-cni`. The
  uploaded binaries were already test-feature builds; the bin-only build was
  discarded work.
- **Concurrent test crates.** One Cargo invocation compiles the two test
  crates concurrently once the shared library is done, instead of in two
  sequential archive builds.

"Before" is the median of 160 full-mode PR runs from 2026-09-18 to 2026-09-24.
"After" is PR run
[35974584845](https://github.com/ferrum-edge/ferrum-edge/actions/runs/35974584845),
the first run of this change. Milestones are minutes from run creation.

| Step or milestone | Before | After |
|---|---:|---:|
| `setup-rust-ci` (`ci-debug` restore, full key match) | 50 s | 67 s |
| Build gateway + ferrum-cni binaries | 405 s | — |
| Build test targets and binaries | — | 490 s |
| Build integration tests archive | 413 s | 7 s |
| Build functional tests archive | 80 s | 4 s |
| Four artifact uploads | 46 s | 50 s |
| `Build Test Artifacts` job | 16.7 min | 10.5 min |
| `Build Test Artifacts` done | 19.0 | 11.6 |
| Integration / functional / Redis shards start | 20.2–21.1 | 11.6–11.7 |
| `Functional Tests (data-plane)` done | 36.0 | 27.7 |
| `Tests` done | 35.9 | 28.0 |

In the "after" run, no registry dependency recompiled: the `ci-debug` restore
covers the whole test-feature graph. Only local path packages rebuild: the
vendored `[patch.crates-io]` crates, `ferrum-ebpf-common`, and `ferrum-edge`.
rust-cache does not keep local packages, so every producer spends about 18 s
on the vendored crates before the library starts. Both archive steps find
every unit fresh and only package it.

**Split producer, evaluated and not adopted.** Building the functional archive
in its own job would not help the critical path. A local `cargo --timings` run
of this build (4 cores, `CARGO_BUILD_JOBS=3`) spends 539 s on the `ferrum-edge`
library. After that, the test crates compile concurrently:
`functional_tests` takes 169 s and `integration_tests` takes 188 s. A
functional-only producer would finish at most about 25 s sooner, but each PR
would pay for a second full library compile on another runner.
Integration shards are also not on the critical path: they finish in about
4 minutes, while the slowest functional shard takes about 14. These runs
predate the `data-plane` / `data-plane-runtime` split, so `data-plane` was
one 16-minute shard then.

### Ambient registry cache migration (#4643)

The Ambient image recipes import target-specific BuildKit registry caches
from `ghcr.io/ferrum-edge/ferrum-edge-buildcache`. Relevant main pushes and main
workflow dispatches use a dedicated writer job with `packages: write`. PRs,
merge groups and other dispatches use a reader job with only `contents: read`
and no registry login. Both jobs retain every production-image contract check;
`ambient-host-udp-image` requires the selected job to pass and the other to skip.
The existing outer required check remains `Ambient Host UDP Live`.

This replaced the former `ambient-host-udp-images` GHA scope, whose entries
have expired under the 10 GB/LRU policy. Neither trusted verifier admits that
single-job `type=gha` recipe any more: `verify_cross_build_policy.py` freezes
only the reader/writer/aggregate jobs and `verify_ci_runtime_cache.py` checks
only them (#7281). The Actions limit and $0 budgets remain unchanged.
Each of the three targets has its own `ambient-v1-linux-amd64-` cache tag so a
later target does not overwrite another target's cache graph. GHCR container
storage and bandwidth are currently free under GitHub's published policy.

The dedicated cache package is public, which anonymous fork imports require; a
new package does not become public merely because its source repository is
public, so keep its visibility unchanged. A missing cache still builds cold,
while a failed registry export fails the writer. Do not change shipping package
visibility, and do not delete shipping packages when retiring cache references.

### NodeWaypoint eBPF registry cache reuse

The production eBPF image smoke imports the public Ambient
`ambient-v1-linux-amd64-runtime-ebpf` cache from
`ghcr.io/ferrum-edge/ferrum-edge-buildcache`. Its Dockerfile, `runtime-ebpf`
target, `pr-build` profile and `cloud-secrets,ebpf` features match Ambient's
trusted main writer. NodeWaypoint performs no registry login, export or
Actions archive save for this image, including on main. This removes its
duplicate multi-gigabyte BuildKit archive from the 10 GB Actions quota.

The `force_cold_cache` dispatch option omits registry imports. Both paths keep
the version, iproute2 and distroless inventory assertions, image timing and
required aggregate. Registry import runs within image-build timing; BuildKit
logs provide actual layer-reuse evidence. Telemetry records unknown hit/bytes
for registry reads rather than claiming an Actions cache hit. A missing cache
can still produce a correct cold build. The ordinary default image uses its
own `default-v1-linux-amd64-runtime` registry cache, maintained only by the
trusted-main writer in this workflow. All package and billing settings stay as-is.

### Shared default-profile live dependency cache (#4643)

This heading is historical: no job produces or restores a
`ci-netns-capture-live` archive any more. The current map is:

- **Netns Source Capture** and **Two-Cluster Mesh Live** (in `ci.yml`) and the
  **Ambient host-UDP live-kernel** job (`ambient-host-udp-live.yml`) call
  `setup-rust-ci` with shared key `ci-debug` and the default `save: "false"`,
  and compile with `CARGO_BUILD_JOBS=3`, `CARGO_PROFILE_DEV_DEBUG=0`,
  `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_PROFILE_DEV_SPLIT_DEBUGINFO=off`, and
  `CARGO_PROFILE_TEST_SPLIT_DEBUGINFO=off`. They restore through
  `Swatinem/rust-cache` the archive Unit Tests (`core` shard) saves on main,
  and never save. All 12 `ci-debug` lane members share those exact profile
  settings (while `coverage.yml` and `fuzz-smoke` keep `line-tables-only`
  under their own cache keys).

Matching `ubuntu-26.04` runner labels and Cargo download variables do not by
themselves establish a shared archive: the rust-cache key also hashes every
`CARGO*`/`RUST*` variable, so a lane member must export exactly the lane's
values. Cargo still checks source fingerprints and each job independently
executes its own required tests.

#### Ambient host-UDP live build

Until November 2026 the Ambient job restored `ci-netns-capture-live`, a key
nothing had saved since the #4643 rollout (`No cache found.` on every run), so
it compiled cold every time with the dev profile's full debuginfo and no
`CARGO_BUILD_JOBS` cap. The privileged live step itself takes about ten
seconds; the build was the whole job. Over 2026-11-08..15 the build step took
19.6-33.6 minutes (median 29.0) on 72 successful attempts against the
45-minute timeout. Nine attempts died in that step instead: six hit the
timeout with no job log uploaded, and three ended with exit 143 and "The
runner has received a shutdown signal", each 10-12 minutes into compiling the
`ferrum_edge` library test harness (the step the Netns job documents as
peaking above 15 GB on the 16 GB runner). The job also ran a separate
`cargo build --bin ferrum-edge` that resolved the feature set without
dev-dependencies, recompiled the dependency graph and library (about 7.5
minutes), and was then overwritten by the `functional_tests` build.

The job now matches the Netns Source Capture shape: it joins the `ci-debug`
lane with that lane's environment, adds 12 GB of swap before the compile, and
drops the redundant binary build. Superseded *pending* main pushes are still
cancelled by the workflow's concurrency group before any job starts; those
runs create no `Ambient Host UDP Live` check, so they never turn a commit red.

Historical September sharing (pre-rollout): the September 7 logs showed an
additional key split: Ambient's environment hash was `c3076958`, while
Netns/Two-Cluster used `08f74bf7`. The main CI workflow exports
`CARGO_NET_RETRY=10` and `CARGO_HTTP_MULTIPLEXING=false`; Ambient previously
relied on the same values in `.cargo/config.toml`. The pinned Rust cache
hashes the exported variables even though these two settings only affect
downloading. Ambient was changed to explicitly export the same values (and now
also exports `CARGO_TERM_COLOR=always`, which `Swatinem/rust-cache` hashes
too) and use the shared lane namespace, so the complete key matches without
relying on toolchain side effects. Merely changing the shared-key label without
matching those inputs would still have created two archives.

The completed Ambient/Netns archives at that time were 2,637,841,434 /
2,637,871,806 bytes, and sharing then removed another roughly 2.64 GB
duplicate producer; those figures are historical measurements, not a current
cache-hit, retention, quota, or compile-time claim. Ambient's separate GHCR
image cache is unaffected. The frozen Ambient contract and regression
mutations now require the `ci-debug` namespace and its explicit network,
job-count and debuginfo settings.
Unit (`test-unit`), `build-test-artifacts`, and the other debug-profile jobs
share `ci-debug`, while lint, feature-specific (`fips-build.yml`,
`windows-confinement.yml`), coverage, standalone-cargo, fuzz, and release-binary
profiles keep separate keys. Reassess this map if any job changes its build
profile, features, toolchain, environment or target layout.

The broader quota issue still requires Unit/Lint/Artifacts retention across
subsequent main runs; the historical sharing change alone is not evidence
that every required cache survives.

### Completed-job Rust cache saves (#4643)

Main run 34064592905 was cancelled during dependency fetching before its Istio
job compiled anything. Its failure-save post-action published a 168,625,963-byte
archive under the normal immutable cache key. Later exact-hit consumers cannot
enrich that entry because the pinned cache action treats an exact hit as up to
date. This compounds cancellation amplification and quota eviction.

`setup-rust-ci` defaults `cache-on-failure` to `"false"`, and every lane
producer passes `"false"` explicitly. The pinned cache action's
post-step runs on job success, so cancellation during fetch or compilation
cannot reserve a normal immutable key with an incomplete archive. Cache writes
remain restricted to trusted main events; PRs and merge groups only restore.
This changes the shared action only: direct cache sites, including the separate
FIPS producer contract, retain their existing policies.

A failed job no longer publishes new dependency/compiler state even if its
compilation completed before a later test failed. It can still read a previously
completed archive. This tradeoff prevents the observed fetch-only archive from
remaining the exact-key baseline indefinitely. The runtime-cache verifier covers
enabled, commented-out, expression-based and duplicate failure-save regressions.
#4643 was closed on 2026-09-08; this policy does not by itself bring all
archives under quota.

The action's frozen trusted-base comparison requires the explicitly authorized
reviewed policy adoption. No generation admission or ruleset change is retained.
Known incomplete archives need separate evidence-based retirement so a subsequent
successful main producer can populate their keys. Do not purge unrelated caches.
Capacity stays at 10 GB and spending budgets stay at $0.

### CI latency report (#4672)

`.github/scripts/ci_latency_report.py` is the read-only latency report issue
[#4672](https://github.com/ferrum-edge/ferrum-edge/issues/4672) asks for before
any cancellation, batching, or cadence policy is changed. It reads the Actions
API and separates:

- **queued time** — job creation to job start, per job and in aggregate;
- **execution** — job start to job completion, with a slowest-job table;
- **serial dependency** — run creation to the last job completion, plus a
  dispatch-wave count. A wave is a group of jobs created within 30s of each
  other; the wave count approximates dependency depth because the Actions API
  does not expose `needs:` edges. It is labelled as an approximation in the
  rendered report, not presented as a graph read;
- **attempt number** — the run-attempt histogram and the number of distinct
  heads validated more than once;
- **cancellations** — run conclusions per event, and the job-execution minutes
  that landed inside runs that were eventually cancelled. That second figure
  includes jobs that completed *before* the cancellation, so it is not a claim
  that every minute was wasted, and a `cancelled` conclusion is not by itself
  evidence of pending coalescing rather than a lost hosted runner;
- **whole-required-set completion** — per exact `(head_sha, event)` pair, how
  many heads had every required context succeed and how long that took. The
  required-context inventory is read from
  `.github/required-publication-checks.json`, so the report cannot drift from
  the publication gate's own list. `push` heads exclude the
  pull-request-head-only context (`Trusted Cross Build Policy`), which
  structurally cannot run for a push; counting its absence as latency would be
  wrong. Incomplete heads stay in the denominator, and the percentiles cover
  only complete sets, so they carry survivorship bias.

Collect across **all** workflows (the default), not just `ci.yml`: a
collection narrowed to one workflow can never complete a required set, and the
rendered report says how many of the required workflows the collection
actually contained so a narrow window cannot be misread as a finding.

Run it from the `CI Latency Report` workflow (`workflow_dispatch`, or the
Monday 07:00 UTC schedule). The workflow uploads `ci-latency-report`
containing the rendered Markdown, the JSON summary, and the raw run/job
records it was computed from, so a later reader can re-derive the numbers
without re-querying the API:

```bash
python3 -I .github/scripts/ci_latency_report.py --self-test
python3 -I .github/scripts/ci_latency_report.py --check-inventory
python3 -I .github/scripts/ci_latency_report.py \
  --repository ferrum-edge/ferrum-edge --workflow all --runs 400 \
  --output-dir ci-latency-report
python3 -I .github/scripts/ci_latency_report.py \
  --input-dir ci-latency-report/raw --output-dir rerender
```

The lane holds `contents: read` and `actions: read`, never dispatches,
re-runs, or cancels anything, and is not a branch-protection-required check.
Pull requests run only the offline self-test and the inventory parse; the API
collection is paid on an explicit dispatch or the weekly schedule. The Actions
listing API caps a query at 1,000 results, so the tool caps `--runs` at 1,000
and a wider window has to be collected in slices, exactly as the week-long
baseline audit on #4672 was.

#### What this does *not* settle

The acceptance criterion on #4672 is a representative week compared against
the week-long baseline recorded on that issue (2026-08-30 → 2026-09-05:
p50/p95 exact-SHA required-set readiness of 94.1/220.9 min for PR heads and
64.7/115.3 min for merge groups, 91.7% main-push cancellation, and 1,635.2
CI-only runner-minutes per merged PR). This tool makes that comparison
repeatable; it does not perform it. #4672 was closed on 2026-09-09.

#### Merge-queue batching and coordinated cadence (evaluation, not a decision)

Latest-wins cancellation on superseded pull-request heads stays exactly as it
is. It is the cheapest correct policy for a head that no longer exists, and
#4672 explicitly asks to keep it.

The open question was `main`. During the baseline week the main workflow
cancelled superseded main runs, and publication requires a complete exact-SHA
set, so a push burst could prevent any main validation run from finishing and
discarded unsaved warm caches. Three options were evaluated:

1. **Enable a merge-queue rule.** The active ruleset (`Main merge queue and
   root review gate`) is named for a queue but currently contains only
   deletion protection, non-fast-forward protection, and the required status
   checks — there is **no `merge_queue` rule**. Historical merge-group runs are
   evidence that a queue was once configured, not that one is required today.
   Enabling one batches landings, so `main` receives fewer, larger pushes and
   each validation run has a better chance of completing. The measured cost is
   real: the baseline week spent 85,207 CI runner-minutes on merge-group runs,
   22,721 of them in runs that were eventually cancelled, because every
   synthesized SHA is validated in addition to the pull-request head. Any
   change here is a separately reviewed repository-settings proposal, not a
   workflow edit.
2. **Coordinated update cadence with no settings change.** Land already
   reviewed, green, independent pull requests in deliberate batches and follow
   the resulting combined main validation while it is progressing, rather than
   merging continuously. This is the current operational practice. It needs no
   ruleset change and no extra synthesized-SHA validation, but it depends on
   an operator, and the waiting time of a ready-to-land change is a cost that
   must be measured separately rather than assumed to be zero.
3. **Relax main-push cancellation.** Letting every superseded main run finish
   would convert the 91.7% cancellation rate into runner-minutes rather than
   removing it, and a stale run must never be allowed to overwrite newer
   artifacts. The adopted variant coalesces instead: main pushes are never
   cancelled, and at most one newer push waits behind the run in flight (see
   [Main-push concurrency](#main-push-concurrency)).

Further decisions belong to maintainers, informed by a post-change week from
the report above measured with the same joins as the baseline.

### Release build tail: timings, budgets, and the profile experiment (#4674)

**Status: budgets and timings capture landed directly on `main` (2026-09-09);
the shipping-profile experiment remains not adopted.** The `build-release-binaries`
job originally carried `timeout-minutes: 180` with 165 on each build step and
uploads `target/cargo-timings/` as `release-build-timings-<target>` (14-day
retention), while `build-release-arm64-cross` originally carried
`timeout-minutes: 120`. The v1.0.0 macOS recovery moves macOS to `macos-15`,
passes `--bin ferrum-edge` on macOS/Windows, drops the unpersisted
`setup-sccache` wrapper, and raises `build-release-binaries` to **320 / 300**
minutes (keeping the Linux x86_64 GNU sysroot compile step at 165 minutes).
The v0.9.19 OOM recovery raises only ARM64 to **240 minutes** for
disk-backed fat LTO and refreezes its job digest in
`verify_cross_build_policy.py`. Everything below records the original budget
evidence and why the
change could not travel through a pull request: `release.yml`'s
`build-release-arm64-cross` is digest-frozen in `WORKFLOW_CONTRACTS`, and
`build-release-binaries` is read as Cross-sensitive and held to `main`'s own
text by the whole-job surface comparison (its former #4301/#4355 generation
pairs are retired precisely because issue #4423 moved it again directly on
`main`). Adding `--timings`, a timings-artifact upload, or a `timeout-minutes`
to either producer is therefore a direct-to-`main` change. See
[Admitted CI job SHA-256 generation transitions](#admitted-ci-job-sha-256-generation-transitions)
and [Published x86_64 GNU producer contract (standing)](#published-x86_64-gnu-producer-contract-standing).

#### Observed tail, and the budget it justifies

| Producer / target | Observation | Source |
|---|---:|---|
| `build-release-binaries` — macOS aarch64 (job) | 2h16m18s | main CI run 34008463614 |
| `build-release-binaries` — macOS x86_64 (job) | 2h00m21s | main CI run 34008463614 |
| `build-release-binaries` — Windows x86_64 (compile step) | 84m36s | main CI run 34008463614 |
| `build-release-binaries` — Linux x86_64 (compile step) | 38m21s | main CI run 34008463614 |
| `build-release-arm64-cross` — ARM64 (compile step) | 45m39s | main CI run 34008463614 |
| Cold shipping-profile study, macOS aarch64 / x86_64 / Windows | 55m35s / 54m20s / 54m10s | run 34071933579 |
| Same-source host comparison, `macos-15` vs `macos-15-intel` | 4,184.63s / 4,668.32s | run 34084116391 |

Before the budgets landed, every one of those jobs ran with no
`timeout-minutes`, i.e. the 360-minute Actions default. That default is an
accident, not a budget: a hung release build burns six hours of a serialized
publication path before anyone sees a failure.

Derived budgets, using the worst observed job duration plus headroom for a
cold cache and a slow runner:

- `build-release-binaries`: originally `timeout-minutes: 180` / `165` (1.32× the
  136.3-minute worst observed job). After all six macOS jobs across the three
  `v1.0.0` attempts (run `47119800070`) hit the 165-minute timeout on
  `macos-26-arm64` across two image versions (`20261130.0538.1` for all three
  ARM64-target jobs and attempt 1 x86_64; `20261123.0526.1` for attempts 2–3
  x86_64) — where the elapsed span between the first and last dependency
  `Compiling` log lines slowed from 3m40s to 11m06s–12m55s (~3×) on ARM64 and
  from 8m25s to 12m01s–14m18s (~1.4–1.7×) on x86_64 compared to the successful
  `v0.9.21` rerun (`44972356983` attempt 2) — the job moved macOS to
  `macos-15`, restricted macOS/Windows compiles to `--bin ferrum-edge`
  (avoiding concurrent fat-LTO with the discarded Linux-only `ferrum-cni`
  binary on 7 GB RAM), dropped the never-persisted `setup-sccache` wrapper
  (matching `ci.yml` #7285), and raised the job/macOS-Windows compile budget to
  **`timeout-minutes: 320` / `300`** (leaving the Linux x86_64 GNU sysroot
  compile step at `165` minutes).
- `build-release-arm64-cross`: originally **`timeout-minutes: 120`** — 2.6×
  its 45m39s observed compile step. The v0.9.19 recovery uses **240 minutes**,
  twice that allowance and over 5× the observed compile, to include swap
  provisioning, image/sysroot preparation and disk-backed LTO. The v0.9.19
  production run 40457120201 supplied the timing evidence: the ARM64 build
  step, including the fat-LTO link, took 36 minutes 1 second with the 32 GiB
  swap provisioned.

Both remain below 360. The ARM64 increase accompanies a demonstrated OOM
capacity fix, rather than an unexplained hang. Subsequent budget changes
should use successful production timing evidence.

#### Timings capture and step-level timeouts

A job cancelled by a job-level `timeout-minutes` skips its remaining steps, so
the step budget and upload step are arranged as follows:

1. the `Build release binary` step (the macOS and Windows cells) passes
   `--timings`; the x86_64 GNU cell builds through the pinned sysroot script,
   which does not pass the flag;
2. **that step** has its own `timeout-minutes` (300) below the job budget
   (320), leaving up to 20 minutes minus setup and step-termination time for
   post-step cleanup and any `if: always()` upload steps to run if the build
   step times out;
3. `target/cargo-timings/` is uploaded with `if: always()` as
   `release-build-timings-<target>`, distinct from the canonical
   `release-binaries-<target>` artifact — a second uploader of the canonical
   name is refused outright by `linux_gnu_producer_contract_errors`, and the
   timings artifact must never be able to collide with the bytes the ABI gate
   scanned.

On stable Cargo, `--timings` writes HTML timing reports (`cargo-timing.html`
and a timestamped copy, single-digit megabytes, with no JSON sidecar) only when
a build finishes. A compile killed mid-build by step timeout produces no report
(as observed across all six timed-out `v1.0.0` macOS jobs), so the upload uses
`retention-days: 14` and `if-no-files-found: warn` to handle missing reports
cleanly without failing the upload step.

#### Shipping-profile experiment plan (not adopted)

The shipping profile — `opt-level = 3`, fat LTO, one codegen unit — is
**unchanged** and must stay unchanged until a runtime-regression budget is
agreed in advance. The measurements that exist already argue against a naive
swap:

- Same-host paired study (run 34064983492, one AMD EPYC 7763, four vCPUs,
  fresh separate targets, compiler caching disabled): fat/thin compile
  1,804.24s / 1,085.28s — thin was 39.8% faster — but the executable grew
  21.8% (93,403,200 → 113,730,080 bytes) and gateway throughput fell across
  every protocol (HTTP/1.1 −5.45%, HTTP/1.1+TLS −6.07%, HTTP/2 −4.97%,
  HTTP/3 −3.65%), with HTTP/2 p99 up a median 15.04% and one TCP+TLS p99 pair
  up 42.92%. Compilation order was fixed fat-then-thin, so OS/source cache
  effects remain a confounder, and these are short-run descriptive numbers,
  not confidence bounds.
- A native Intel macOS host was 11.56% *slower* than its ARM counterpart on
  the same source, so "bigger runner" is not an established win either.

The timings capture and finite budgets have landed. The remaining work is:
(1) agree an explicit tolerated throughput/p99 regression budget *before* any
profile comparison is scored; (2) re-run non-publishing release-profile and
platform studies (the dated lanes were retired in #7279) against that budget,
including protected ARM64
Cross phase measurements and oldest-baseline ABI/install/image results on
every platform whose compiler or linker settings change. No CI verification
profile is ever published as a release, and exact-SHA publication gates,
protected Cross isolation, FIPS boundaries and reproducible toolchain inputs
are untouched by any of this.

## See Also

- [Docker Deployment](docker.md) - Building and running Docker images
- [Main README](../README.md) - Project overview and configuration
- [GitHub Actions Documentation](https://docs.github.com/en/actions)
