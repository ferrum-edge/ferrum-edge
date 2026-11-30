---
paths:
  - "tests/**"
  - ".github/**"
  - "scripts/**"
  - "Cargo.toml"
  - "Cargo.lock"
  - "build.rs"
  - "rust-toolchain.toml"
  - ".cargo/**"
  - "docs/functional_testing*.md"
  - "docs/ci_cd.md"
  - "docs/connection_saturation_benchmark.md"
  - "docs/protocol_perf_regression.md"
  - "docs/infrastructure_sizing.md"
  - "comparison/**"
---

# Testing Rules

## Local Testing Policy

The root CLAUDE.md "Testing Policy" applies (test what changed; CI is the full gate). Additionally:

- Targeted clippy is `cargo clippy --lib --tests -p ferrum-edge -- -D warnings`. CI runs `cargo clippy --all-targets -- -D warnings`; run that locally only for shared infrastructure, broad refactors, pre-release/pre-merge, or congested CI.
- Config/schema/spec/template changes: validate the changed surface, e.g. `ferrum-edge validate`, OpenAPI/schema checks, or targeted config/admin tests.

## Cargo Target Isolation

- Leave `CARGO_TARGET_DIR` unset across parallel worktrees so each uses its own `target/`. A stale inherited value causes `Blocking waiting for file lock on build directory`; work around it per command with `unset CARGO_TARGET_DIR && cargo ...`.
- Sharing `SCCACHE_DIR` is safe. The repo `.cargo/config.toml` names no `rustc-wrapper` (Dependabot's cargo updater has no sccache), so sccache runs only where the user-level `$CARGO_HOME/config.toml` or `RUSTC_WRAPPER` enables it; `scripts/install-build-deps.sh` sets the former.
- Within one workspace, run fmt, clippy, and tests sequentially because they share that workspace's target dir.

## Environment Isolation

Unit tests that use `tests/unit/env_lock.rs` (`EnvGuard`, `with_env_vars`,
`without_env_vars`, `with_env_vars_async`, `StreamAuthMaxLifetimeGuard`) isolate
every ambient `FERRUM_*` variable for the duration of the guard: they snapshot
the process environment, remove those keys, then restore them on drop while
holding the process-wide `ENV_LOCK`. Running a local gateway in the same shell
does not poison `cargo test --test unit_tests` (or the other unit targets). A
test that needs a specific `FERRUM_*` value must set it explicitly inside the
guard; do not rely on host environment.

A guard's lifetime must cover every READ of the value it sets, not just the
write. Issue #5705: a helper set `FERRUM_BASIC_AUTH_HMAC_SECRET` under
`ENV_LOCK`, released the lock, and a sibling `EnvGuard` cleared it before the
test constructed `basic_auth`. Bind `plugin_utils::basic_auth_test_secret_guard()`
for the whole construction phase, or build `BasicAuth` with
`_test_support::basic_auth_with_secret_for_test` and no env at all. `PluginCache`
builds enter the log-schema registry serializer, so take `ENV_LOCK` before
`log_schema_registry_guard()`, never after.

## Runtime State Isolation

Tests must not write into the checkout (issue #5706). Only the `ferrum-edge`
binary resolves an unconfigured `FERRUM_TLS_MANAGED_STORE_PATH` to
`./ferrum-managed-tls`; every test harness gets a private per-process temp dir
for the process-global managed-TLS, ACME, lease, and TLS event stores, and
`TestGateway` sets a per-spawn store dir. Bespoke gateway spawners that run
from the repo root must set `FERRUM_TLS_MANAGED_STORE_PATH` (or a temp
`current_dir`) themselves. The Unit Tests and Integration Tests jobs fail on any
tracked-file change, untracked file, or recreated `./ferrum-managed-tls` after
the suite.

## TLS Inventory Fixture Isolation

TLS inventory cache tests must own their `TlsInventoryCache` and admin metrics
registry through `ProxyState` before cloning it into admin listeners. Use
`TlsInventoryCache::with_collector` for a counting collector; never pin a fake
in the production process cache. Config publication invalidates the cache on
that proxy state. TLS events still invalidate the production process cache.
An isolated registry is also required: otherwise concurrent scrapes can replace
each other's certificate gauges even when their collection caches are separate.

Issue #5544 reproduced under `cargo test --test integration_tests admin` because
unrelated admin/config fixtures invalidated a global counting collector's cache.
Keep this invocation working with Cargo's ordinary parallel test threads. Hosted
CI runs integration tests under nextest (one process per test), so this
single-process property holds by construction and is not gated: a test that
re-pins global inventory or registry state would pass CI and reintroduce #5544.
Only the families the admin handler itself publishes (TLS inventory gauges,
snapshot freshness, admin connection metrics) follow the proxy state's
`admin_metrics_registry`; every other metric producer stays on the global
registry.
Use collector channels to hold a refresh in flight and join its returned task
handle to observe completed publication; fetch entry alone is not completion.
Do not substitute sleeps, scrape retries, or runner/process isolation for ownership.

## Test Placement

- Prefer external tests under `tests/` over new inline `#[cfg(test)] mod tests` in production source files.
- Do not add ad hoc test runners, manually invoked assertions, mock fixtures, or test-only runtime branches to main source modules.
- Exception (issue #7122): a small, inert per-operation test hook is allowed in a main source module when it does nothing while unset and costs at most a relaxed atomic load, a plain flag read, or a task-local lookup per operation — no lock, allocation, or I/O — and is set only through a `#[doc(hidden)]` `*_for_tests` entry point (for example `ai_tool_governor`'s `approval_clock_offset_ms`, `api_chargeback`'s `invalidate_every_render_walk`, and `compression`'s `TEST_CODEC_BUDGET` / `TEST_RESPONSE_BUFFER_BUDGET` task-locals). `#[doc(hidden)]` `*_for_tests` accessors and constructors that only read state or build an instance are allowed too.
- Anything else test-only goes behind the `test-support` cargo feature (`#[cfg(feature = "test-support")]`), which never ships: fault injection on a durable-write, security, or billing path, and any hook that takes a lock or allocates on every operation even when unset. The crate's self dev-dependency (`ferrum-edge = { path = ".", default-features = false, features = ["test-support"] }` in `Cargo.toml`) turns the feature on for every test, bench and example build on both crypto profiles. `cargo build --release` resolves no dev-dependencies, so release, Docker, and FIPS artifacts never get it. Give a gated per-operation check a `#[cfg(not(feature = "test-support"))]` stub (for example a snapshot that returns `None`) so production call sites compile unchanged and the check folds away. The `api_chargeback_sink` billing spool's `SpoolFsFault` / `SpoolFsOps::with_fault` fsync/rename/directory fault dispatch, its faulted constructors, and its process-global spool write/walk/replay hook slots are gated this way.
- Existing inline tests may remain, but new coverage should use `tests/unit/<category>/<module>_tests.rs`, `tests/integration/`, `tests/functional/`, or `tests/conformance/` when possible.
- If private-only behavior cannot be tested externally without widening a runtime API, keep any inline test module minimal and do not add production-visible test helpers.
- Public API tests go in `tests/unit/<category>/<module>_tests.rs`.
- Component interaction tests go in `tests/integration/`.
- Full binary E2E tests go in `tests/functional/` with `#[ignore]` and require `cargo build --bin ferrum-edge`.
- Istio and xDS compatibility coverage goes in `tests/conformance/<category>.rs` with `register_feature!`.
- New `tests/unit/` files must be added to the appropriate `tests/unit/<category>/mod.rs`.

## Shared-Invariant Parity: When Fixing One Path, Name The Siblings

Issue #4792 catalogued thirteen separately-filed defects with one shape: a rule
was corrected on ONE call site or ONE protocol path, and the siblings that share
the same rule were left behind. In two cases the correct code's own comment
described the failure its sibling still had.

- Before landing a fix, ask who else carries the invariant: the other protocol
  paths (H1/H2, WebSocket, H3, gRPC, HBONE, raw TCP/UDP), the other direction
  (request vs response), the other providers (`dns_sd` / Consul / Kubernetes),
  the other CLI subcommands, the other pool families. Name them in the change,
  even when the answer is "none".
- Prefer correcting the shared helper over defending at the call site. A local
  workaround leaves every other caller with the original bug, and later reads as
  evidence that someone already hit it.
- When a composed value (a pool key, a metadata blob) gains a field, re-check
  every consumer that parses it. Match a delimited segment, not a terminal one,
  so appending a field cannot silently disable a matcher.
- Encode the answer as a parity test rather than a comment. The pattern is the
  existing three-way `builtin_parity` registry/factory/metadata set-equality
  check: a table that enumerates the siblings and fails when a new one is added
  without the invariant.

Where the invariant cannot be observed at runtime without a live server, assert
it structurally over `src/` (the technique `dp_config_admission_sites_tests.rs`
and `allowed_methods_logging_tests.rs` already use), so a new sibling breaks the
build rather than shipping the gap.

The parity tables live in:

- `tests/unit/gateway_core/shared_invariant_parity_tests.rs` — circuit-breaker
  HALF_OPEN probe release, discovery-target health pruning, RFC 9113
  protocol-NACK classification, CLI external-secret resolution, discovery
  dial-identity dedup, the `pool_shard_amount` minimum, SVID
  generation-segment matching across all four pool families, pinned
  non-ephemeral host ports across every Docker-backed test fixture, and the
  gateway-owned `x-consumer-*` request-header namespace across every ingress,
  dispatch, trailer, WebSocket, AI-provider, and plugin-admission boundary.
- `tests/unit/plugins/waf_body_charset_parity_tests.rs` — wide-charset
  (UTF-16/UTF-32) body decoding on both the request and response scan paths.

Add a new table to those files when you fix an invariant that more than one path
shares.

## Targeted Commands

- Existing inline source test: `cargo test --lib <module>::tests`
- Public API: `cargo test --test <unit target> <filter>` — four unit targets: `unit_tests` (config, admin, tls, identity, secrets, cli, notifications, util), `unit_plugins_a_tests` (plugin test files a–j), `unit_plugins_b_tests` (plugin test files k–z), `unit_gateway_core_tests` (core runtime)
- Cross-module behavior: `cargo test --test integration_tests <filter>`
- Proxy hot path: `cargo build --bin ferrum-edge && cargo test --test functional_tests <filter> -- --ignored`
- Multi-protocol perf: build once with `cargo build --release`, then `bash tests/performance/multi_protocol/run_protocol_test.sh {http1|http1-tls|http2|http3|ws|grpc|tcp|tcp-tls|udp|udp-dtls|all} [--duration N] [--concurrency N] [--skip-build]`

## Coverage

- Coverage is opt-in and not part of the normal local-test loop. Run when investigating untested code paths or after adding tests for a new module.
- Install: `cargo install cargo-llvm-cov --locked && rustup component add llvm-tools-preview`.
- Run: `scripts/coverage.sh` (lib + unit + integration). HTML report path is printed at the end.
- Narrow scope: `scripts/coverage.sh -- <filter>` forwards to `cargo llvm-cov`. Example: `scripts/coverage.sh -- plugins::cors`.
- CI coverage (`.github/workflows/coverage.yml`) measures lib/unit/integration plus the functional suite: the `functional-1`/`functional-2` partition shards and the serial service-backed `functional-data` shard run `functional_tests` against the instrumented binary. Local `scripts/coverage.sh` omits functional tests unless passed `--functional`. Conformance stays excluded (separate reporter). A gateway killed with SIGKILL writes no profile; stop spawned gateways through the graceful-shutdown helpers.
- Coverage outputs (`target/llvm-cov/`, `target/llvm-cov-target/`) are gitignored.

## Simulating A Server Going Away (tonic)

- `JoinHandle::abort()` on a task running `tonic::transport::Server::serve_with_incoming` does **not** disconnect existing clients. tonic spawns a detached `tokio::spawn` task per accepted connection, so aborting the accept loop only closes the listener; every established stream keeps being served.
- A long-lived server-streaming RPC (`ConfigSync.Subscribe`, `MeshSubscribe`, xDS ADS) therefore survives the "shutdown", and any assertion that depends on the client noticing — reconnect, CP/DP failover, stale-snapshot fencing — passes vacuously.
- `serve_with_incoming_shutdown` is not sufficient either: its signal triggers a *graceful* per-connection shutdown (GOAWAY), which never ends an infinite response stream.
- To genuinely sever the transport, own the server's runtime and shut it down (`tests/integration/cp_dp_grpc_tests.rs::SeverableTestCpServer`): dropping the runtime aborts the accept loop and every per-connection task, closing their sockets.
- Any failover test must additionally assert the client actually reached the fallback (e.g. `wait_for_cp_url`) before asserting what the fallback may or may not do. A negative-only assertion after a fake shutdown proves nothing.
- A `tokio::sync::broadcast` push to a CP that currently has no subscriber is silently dropped, so "the DP never applied X" can pass because X was never delivered. Assert delivery (`Sender::send` returns the receiver count) and a DP-side effect of the rejection (sticky `config_diverged` or its `config_divergence_recoveries_total`) rather than the absence alone.

## Functional Test Rules

- Capture startup output to files through `TestGateway` or `GatewayChildGuard::spawn`
  for spawners using `wait_for_spawned_gateway`. Other spawners use `Stdio::null()`
  unless they read their pipes. `Stdio::piped()` without reading can deadlock.
- All functional/integration listener ports must use the cross-process registry
  in `tests/scaffolding/port_registry.rs`, including TCP, UDP/H3/DTLS, gRPC,
  stream listeners, raw backends and deliberately held wildcard listeners.
  Nextest runs each test in its own process: a process-local set is insufficient.
  The registry uses advisory owner locks and lease tables under
  `target/test-port-leases-v1` (or `CARGO_TARGET_DIR`). Never delete that directory
  while tests run. Dead owners are reclaimed by advisory-lock liveness, not PIDs.
- Use `tests/scaffolding/ports.rs`: `reserve_port`, `reserve_port_pair`,
  `reserve_udp_port`, `reserve_colocated_tcp_udp` or `reserve_refused_tcp_port`.
  Drop releases an unused reservation's lease. `into_listener` / `into_socket`
  preserve the bound socket and extend the lease until test-process exit.
  `drop_and_take_port` / `unbound_port` / `unbound_tcp_port` release only the
  socket for a consumer that binds itself; the lease survives the handoff.
  Released subprocess handoffs and the screened reservation helpers exclude
  the host's ephemeral source range (Linux
  `/proc/sys/net/ipv4/ip_local_port_range`, default 32768–60999 when absent)
  from candidates 10240–65535; the generic harness uses the same
  outside-source-range candidate policy. `reserve_refused_tcp_port` is the
  held exception: it binds `127.0.0.1:0` and leases the kernel-assigned port
  (`PortRegistry::lease_with` rejects zero/occupied ports but applies no
  source-range filter to that returned number), so a genuine refused-backend
  reservation may sit inside the source range and must stay bound. Keep
  `reserve_refused_tcp_port` held for refused-connect fixtures; use
  `reserve_future_tcp_port` (the screened constructor, via `handoff_ports()`)
  for a future subprocess listener that starts refused.
  Native fixture sockets use `TestSocket::bind_test` with `127.0.0.1:0` (or the
  required wildcard/IPv6 address) and stay bound until their consumer finishes.
  Nonzero `bind_test` ports must already belong to the calling process.
  No test may bind a hard-coded, arithmetically derived or self-probed port;
  per-file port helpers must delegate to the shared allocator. Multi-port
  allocations must retain each lease so every returned number is distinct.
- Keep the gateway's bounded port-race retry for nonparticipating OS processes.
  The registry is the primary guarantee; do not serialize shards, add `#[serial]`,
  or retry client connections to conceal collisions.
- **Shutdown and drain assertions need positive evidence** (issue #5739). A
  connect that succeeds and then stays silent is not a refused listener. A read
  that stalls, ends early, or ends at a close with no framing is not a
  response. A wait that times out is not a graceful exit. Check that the
  signal was delivered and that the exit status is 0, and hold in-flight work
  with a backend barrier, not a sleep. `functional_graceful_shutdown_test.rs`
  has the closure probe, the typed HTTP/1.1 reader, and fake-peer tests that
  check both. Hyper adds `Connection: close` by itself once
  `graceful_shutdown()` disables keep-alive, so the gateway's own drain hint is
  pinned in `tests/integration/graceful_shutdown_tests.rs` with the listener's
  shutdown channel left unsignalled. A closed proxy port does not prove drain
  has begun: the drain flags are set only after every listener task returns
  (issue #5821). Before you assert drain-flag behaviour from a real process,
  wait for `overload::SHUTDOWN_DRAIN_BEGUN_LOG` (`expect_drain_begun`). A hyper
  client closes an idle connection once its last `SendRequest` drops; keep the
  sender alive when asserting that the server closed it.
- Readiness is not identity — and that applies to bespoke spawners too, not just `TestGateway`. Bespoke spawners mint a `SpawnedGatewayIdentity` per attempt, `apply_to_command` it, and wait on the child-bound `wait_for_owned_gateway_identity` (issue #7076): the metrics-token `/health` tier alone is also granted by `FERRUM_METRICS_ALLOWED_CIDRS`, and a bare TCP accept let a foreign H2 fixture answer (and `PROTOCOL_ERROR`-reset) an RFC 8441 Extended CONNECT handshake (issue #3435). `wait_for_child_gateway_readiness` is the health-only alternative for a scenario that cannot enable admin auth; `bespoke_spawner_readiness_contract_tests.rs` pins each site.
- `TestGateway` mints a per-spawn-attempt admin JWT secret/issuer and `FERRUM_METRICS_BEARER_TOKEN` (effective caller overrides win; explicitly shared credentials are only as unique as the value chosen). On the standard spawn path with admin-auth verification, its barrier is a conjunction: ready `/health`, HTTP 200 from JWT-only `GET /proxies` under the effective attempt identity (`wait_for_owned_gateway_identity`), and `Child::try_wait` liveness around the waits and before success; that combination, not health detail alone, proves the child owns its proxy port, because `ready` flips only after every listener bind and `/health` detail is also granted by a matching metrics token or an allowed source IP. When admin-auth verification is not enabled the caller takes an explicit health-only alternative instead — do not imply every builder/mode takes the JWT path. Do not weaken the authenticated path to an unauthenticated `/health` or a bare TCP accept, and do not add sleeps or test-level retries in its place.
- Use a struct harness with `try_new()` retry wrapper or a `start_gateway_with_retry()` helper.
- Every retry needs fresh ports and fresh temp dirs/DBs. Reusing killed SQLite can corrupt WAL.
- Backend/echo server should hold its listener. Do not drop+rebind; pass pre-bound `TcpListener` to `start_echo_server_on()`.
- `wait_for_health` returns `bool` or `Result`; it must not panic.
- **Every testcontainer fixture** — `tests/service_integration/` and
  `tests/secrets_functional/` alike — pins host ports outside Linux
  `/proc/sys/net/ipv4/ip_local_port_range` through
  `tests/service_integration/common/host_ports.rs` (the secrets fixtures include
  that module with `#[path]`) and retries only Docker
  `port is already allocated` / `address already in use` bind failures with a
  fresh port (issue #3999; same family as #3993). Do not let Docker auto-assign
  ephemeral host ports, and do not blanket-retry unrelated container-start
  errors — a fixture that genuinely cannot start must still fail in CI.
  `tests/unit/gateway_core/shared_invariant_parity_tests.rs` asserts this
  structurally over both fixture modules. Every container `start()` in both
  suites goes through `tests/service_integration/common/container_retry.rs`
  (`start_within_deadline`, also `#[path]`-included by the secrets fixtures),
  which retries selected transient container-start error text within one
  bounded deadline — a bounded text heuristic (host-port collisions and
  deterministic/wait-condition markers excluded first) intended to recover
  image-pull/registry flakes, whose generic transport markers (`timeout`,
  `timed out`, `connection reset`, `unexpected eof`) do not by themselves
  establish that the failure happened in the pull/registry phase; the same
  parity file asserts that too.
- **A fixture must prove its PUBLISHED mapping before a test asserts through
  it** (issue #5488). A `WaitFor` log match and a `docker exec` seed both
  observe the container from the inside; neither shows that the host port
  reaches the service. Poll the published endpoint from the host in the fixture,
  so an unreachable mapping fails as a fixture error instead of surfacing as a
  provider/protocol failure inside the assertion under test. Check the exit
  code of a seeding `exec`, too: a silently failed seed makes a
  "resource does not exist" answer look like the behaviour under test.
- **Readiness for a spawned gateway must be bound to THAT CHILD, not to "some process accepts this port"** (issue #2132). A reservation has to be released before the subprocess binds it, so a competing listener can take that port; the child then dies with `Address already in use` while a bare port probe keeps succeeding, and the driver reports the competitor's connection reset as a datapath failure. `functional_mesh_mode_test.rs` is the reference implementation: `wait_for_gateway_listener` polls `Child::try_wait()` before and after each probe, and a `ChildExited` outcome consumes the bounded attempt.
- **A fixture-owned server must not bind a port already promised to a gateway.**
  `bind_fixture_listener` and all native socket fixtures use the same registry;
  rejected ephemeral sockets stay held while a fresh candidate is selected.
  Mesh gateway allocations also avoid the actual network namespace's ephemeral
  source range, through `unbound_port_outside`.
- **An attempt whose gateway died mid-run is VOID**: retry with fresh ports/dirs/control planes instead of returning the resulting transport error. Never retry an observation from a healthy fixture — authoritative protocol responses and fail-closed security assertions must be made exactly once.
- `FERRUM_POOL_WARMUP_ENABLED=true` makes the gateway issue `HEAD /` to each backend at startup and shifts backend-hit assertions by one.
- **Every spawned gateway must be owned by an RAII guard, not a bare `std::process::Child`** (issue #4991). `Child` does nothing on drop, so a panic between spawn and the explicit shutdown call leaves a live gateway holding its ports. Bespoke spawners wrap the child in `crate::common::GatewayChildGuard` at the instant of spawn; `shutdown()` is idempotent and also runs from `Drop`. Never tear a gateway down with a raw `kill()` (a SIGKILLed gateway writes no coverage profile); call `configure_coverage_gateway_command` after `Command::new`. `bespoke_spawner_lifecycle_contract_tests.rs` pins this, the managed-store path and the guard for the spawners migrated in issue #7077.
- **Socket fixtures must not assume Linux host behaviour** (issue #4983): a secondary loopback alias (`127.0.0.2`) exists on Linux but not on macOS; a bound-but-unlistened TCP port refuses on Linux and black-holes on Darwin (`ports::REFUSED_TCP_PORT_REFUSES_CONNECT_IMMEDIATELY`); Darwin's default UDP datagram ceiling is 9216 bytes; and `SO_REUSEADDR` lets a specific-address and a wildcard listener share one port on Darwin. Prefer a shape every supported host provides (`::1` for a second listen identity, a second ephemeral port for a second UDP session, a sub-ceiling payload for transport probes); where the prerequisite is genuinely required, probe for it and skip with an explicit message naming it. See `docs/functional_testing.md` -> "Host-Dependent Socket Fixtures".
- Set `FERRUM_POOL_WARMUP_ENABLED=false` in tests that count backend hits.
- Warmup off does not mean no backend traffic: once ready, file mode still runs
  one capability refresh, which dials a plaintext backend with the h2c preface
  (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`). The preface contains a blank line,
  so a fixture that treats any `\r\n\r\n` as a request head counts the probe
  as a hit. Match the request line instead
  (`functional_graceful_shutdown_test.rs::is_client_request`).
- Keep warmup true when tests require the capability registry to have a `Supported` entry before traffic, such as native H3 or direct H2 routing.
- With warmup off, an HTTPS target's registry entry appears as soon as its HTTP/2 probe answers, with `plain_http.h3` still at its previous value (`unknown` on a first probe) until the HTTP/3 probe finishes. Poll for the exact field a test needs, never for "an entry exists" or for `h2_tls` as a proxy for "the refresh has settled". To hold the HTTP/3 probe open deterministically use `ScriptedH3BackendBuilder::hold_handshakes` / `release_handshakes` (`backend_capability_staged_commit_tests.rs`).

## Fuzz / property lane

- Hostile-parser fuzzing lives in the isolated `fuzz/` cargo-fuzz workspace; see
  `docs/fuzz.md` for budgets, corpora policy, and crash promotion.
- Ordinary full-mode CI runs the deterministic `Fuzz Smoke` property gate
  (`cargo test --locked` in `fuzz/`) in `.github/workflows/ci.yml` on every
  event; it is the only fuzz job in the required `Tests` aggregate.
- The bounded sanitizer smoke runs in its own workflow,
  `.github/workflows/fuzz-smoke-main.yml`, on push to `main` and manual
  `workflow_dispatch` only -- not on `pull_request` (#3902, cost) and not on
  `merge_group` (#4238, blast radius) -- and is not a required check, so its
  ~55-minute sanitizer build stays off main's `CI` critical path. Six targets
  run at `-runs=512`, `-max_total_time=8`, `-max_len=4096`;
  `datagram_client_address` runs as its own invocation at the same bounds with
  `-max_len=65536`, its documented 64 KiB budget (#4442), and `ocsp_response` /
  `jwt_svid` / `tls_material` (#6584) run as their own loop at the same 64 KiB
  `-max_len`. A new fuzz target must be scheduled in that file and in
  `fuzz.yml` (`fuzz_target_schedule_parity_tests.rs`).
- Fuzz caches: `fuzz-property-smoke` holds only the line-tables-only property
  build; `fuzz-sanitizer-smoke` holds only the Cargo registry
  (`cache-targets: "false"`). Do not cache the sanitizer target directory: the
  retired combined `fuzz-smoke` entry was 7.2 GB and evicted
  `ci-standalone-cargo`. Both smoke caches' `save-if` is strictly a push to
  `main`; pull_request, fork, merge_group, and workflow_dispatch never publish
  them (the scheduled `fuzz.yml` `fuzz-sanitized` cache is a separate frozen
  contract). `fuzz-smoke-main.yml` uses `queue: max` so every push to `main`
  gets its own sanitizer run; do not drop it.
- Both smoke lanes compile the whole `ferrum-edge` library in one rustc process
  and need the bounded 12 GiB `/mnt` swap step on the 16 GB runner
  (`docs/ci_cd.md` → "Fuzz lane runner losses (2026-11)").
- Longer sanitizer-backed runs remain scheduled in `.github/workflows/fuzz.yml`.

## CI Expectations

Details for every bullet live in `docs/ci_cd.md`.

- CI is planned by the trusted-base `pr_ci_plan.py` (`ci-plan`), which pins its own authenticated base and rejects frozen verifier/workflow edits. Ordinary documentation, license, and agent-instruction-only PRs run light mode (diff hygiene + `Tests` aggregate); `vendor/` and `charts/` files, the Prometheus metric contract docs, and dependency-governance docs (`docs/dependency-policy.md`, `docs/vendored-patch-lifecycle.json`, `docs/upstream-*`) still select full mode.
- `ci-policy` runs the immutable-base workflow scan alongside compilation on every CI event, including light mode (verifier self-tests run in `trusted-policy-candidate.yml`). `Tests` requires successful `ci-plan` and `ci-policy` plus its post-verification `verified=true` output, even in light mode.
- Full mode runs consolidated unit jobs, three integration shards (`admin-platform`, `mesh-protocols`, and the PostgreSQL/MySQL/Mongo-backed `conditional-live-stores`), five functional shards (`application`, `protocols-a`, `protocols-b`, `data-plane`, `data-plane-runtime`), lint, and the native Linux x86_64 pr-build compile gate. `merge_group` also compile-gates macOS and Windows; push-to-main uses the fast Linux verification build. Performance regression is out of band: `performance-regression.yml` runs daily on the `main` tip and on manual dispatch, never on a PR or main push.
- Helm/eBPF/Secret Backends (`run_secrets_backends`)/PKCS#11 (`run_pkcs11`) jobs are planner-gated and fail closed: pushes to `main`, manual runs, empty/unavailable or unclassifiable diffs, and gate-controller edits schedule them.
- Branch protection must directly require the ten dedicated checks: `Tests`, `Merge Coverage`, `Gateway API Conformance`, `Mesh E2E Sidecar Live`, `Mesh E2E ServiceWaypoint Live`, `Trusted Cross Build Policy`, `Multicluster Federation Live`, `Multicluster Poller Partition Live`, `Ambient Host UDP Live`, and `FIPS Build & Test`. `NodeWaypoint eBPF Live`, `Istio Status CAS Live`, and `CNI Lifecycle Live` are **not** branch-protection-required. Do not add polling mirror jobs back to `ci.yml`.
- `ci.yml` never publishes. Only `main-latest-image.yml` publishes from `main` (`main-<sha>` and a never-backwards `latest`); it never touches version tags, `-ebpf*` variants, or GitHub Releases, and `verify_main_latest_image_workflow.py` pins that contract.
- Releases require the complete `.github/required-publication-checks.json` set for the exact commit: `release-dispatch.yml` verifies the selected main SHA and creates the `v*` tag; the tag-triggered `release.yml` publishes versioned binaries, Docker tags, and the GitHub Release.
- Required secrets are `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN` and `RELEASE_TAG_TOKEN` (release-dispatch tag creation); see `docs/ci_cd.md` -> GitHub Actions Secrets.
- GitHub Actions workflow permissions must be Read+Write for release automation.

## Test Structure

Layout and target list: `tests/README.md`. Unit targets: `unit_tests`, `unit_plugins_a_tests`, `unit_plugins_b_tests`, `unit_gateway_core_tests`; other suite targets: `integration_tests`, `functional_tests`, `conformance_tests`, `windows_confinement_tests` (Windows-only); extra `[[test]]` targets: `service_integration`, `secrets_functional`, `acme_dns01_tests`.

Functional tests are ignored by default. Conformance reporter emits `target/conformance/coverage.{json,md}`.

## Dependency Version Sync

- `tests/performance/multi_protocol/` is not a workspace member and has its own lockfile.
  The workspace `Tests` aggregate therefore never builds it; its own tests
  (its `tests/metrics_tests.rs` and `tests/test_benchmark_validity.py`) run in the
  `Benchmark Harness Tests` workflow, which triggers on any change under
  `tests/performance/multi_protocol/**`. Add new harness tests where that lane
  reaches them.
- Keep protocol deps aligned with root `Cargo.toml`. DTLS, H2, H3, QUIC, tonic, prost, rustls, and related crates can silently fail when versions drift.
- When bumping a shared dependency, update the multi-protocol manifest and run `cd tests/performance/multi_protocol && cargo update -p <crate>`.
- Preserve the `# SYNC:` comments in both manifests.
