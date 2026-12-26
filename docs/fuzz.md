# Adversarial fuzz and property-testing lane

Ferrum Edge carries a **separate** `fuzz/` cargo-fuzz workspace for hostile-input
testing of pure parsers and validators. libFuzzer, nightly, and `proptest` live
only under `fuzz/` — the production `ferrum-edge` binary does not depend on them.

## Targets and invariants

| Target | Surface | Budgets | Invariants |
|--------|---------|---------|------------|
| `traceparent` | W3C `traceparent` parse | 64 KiB input | Fail closed (`None`); accepted values round-trip |
| `config_decode` | YAML/JSON config decode + validation | 64 MiB doc (loader cap), 64 KiB fuzz input | No panic; validation errors only |
| `proxy_protocol` | PROXY v1/v2 header parse | 528-byte header cap | Fail closed; bounded address block |
| `datagram_client_address` | Datagram PROXY v2 DGRAM header + auth/freshness TLV walk + freshness record decode | 512-byte address-block cap, 64 KiB fuzz input (both hosted lanes) | Fail closed; bounded TLV walk; at most one auth and freshness TLV (either may be absent; duplicates refused); valid lengths and freshness encoding when present; no secret/tag/sequence/address output |
| `mesh_udp_frame` | HBONE datagram framing | 64 KiB input, 256 frames/invocation | Length prefix bounded; encode/decode round-trip |
| `k8s_crd` | Istio/Gateway API JSON → translation | 32 objects, depth 64 | Fail-closed translation errors |
| `plugin_config` | Representative plugin JSON validation (one selector byte followed by JSON) | depth 64 | `validate_plugin_config` never panics |
| `ocsp_response` | Hand-rolled stapled-OCSP DER grammar (`tls::ocsp::validate_structure_with_policy`), under both the interoperable and the FIPS-enforced profile | 64 KiB (`MAX_OCSP_RESPONSE_BYTES`, equal to the fuzz input budget) | No panic; an accepted response reports the input length and 1–64 `SingleResponse` entries; FIPS acceptance implies interoperable acceptance with the same structure |
| `jwt_svid` | JWT-SVID strict duplicate-key-refusing JSON parser, compact-token validator, authority PEM admission, and external JWKS bundle admission (one selector byte, then mode-specific bytes; see `fuzz_support::FUZZ_JWT_SVID_MODES`) | 8 KiB token, 4 KiB segment, 64 KiB fuzz input | No panic; no token validates against the fixed fuzz bundle without the authority's signature; an accepted JWKS republishes and re-admits to the same keys |
| `tls_material` | PEM certificate-bundle and private-key admission (`parse_pem_certificate_bundle`, `parse_pem_private_key`) and CRL window classification (`classify_crl_window`) for PEM bundles and single DER records (selector byte; see `fuzz_support::FUZZ_TLS_MATERIAL_MODES`) | 64 KiB fuzz input, 64 CRL records per input | No panic; an accepted bundle holds 1–4096 records; a CRL admitted at the fixed instant reports a later `nextUpdate` |

The `datagram_client_address` target parses attacker-controlled UDP bytes
entirely **before** the MAC decision, so it is scheduled in **both** required
lanes (issue #4442): the `.github/workflows/fuzz.yml` scheduled sanitizer target
list and its shell allowlist, and the byte-frozen push-to-main bounded budget in
`.github/workflows/fuzz-smoke-main.yml`. Its entry point walks the header, both
application-reserved TLVs (`0xE0` authentication tag, `0xE1` freshness record),
and — when a freshness TLV is present — the fixed-length freshness value.
The structural parser the target exercises permits either TLV to be absent
and refuses a duplicate or wrong-length occurrence of each; it does not
require presence. Presence and authentication are enforced separately by the
configured runtime gate (the authentication-required branch verifies the tag
and requires freshness), so structural acceptance of an unauthenticated
envelope here is deliberate and is not an authentication decision.

Both lanes run it at `-max_len=65536`, the target's documented 64 KiB budget
(`fuzz_support::MAX_FUZZ_INPUT_BYTES`), rather than the smoke loop's generic
4 KiB ceiling: a parser whose length boundaries are reachable in one required
lane and unreachable in the other is not actually scheduled. In the bounded
budget it is therefore its own invocation rather than a seventh entry in the
six-target loop; every other bound (`-runs=512`, `-max_total_time=8`,
`-timeout=2`, `-rss_limit_mb=1024`) matches the loop's.

The synthetic corpus covers valid IPv4/IPv6 DGRAM envelopes, `LOCAL` and
`AF_UNSPEC`, an unsupported (`AF_UNIX`) and an undefined address family, a
truncated header, a TLV whose declared length runs past the address block,
duplicate authentication and duplicate freshness TLVs, a wrong-length freshness
value, and an authenticated-shape envelope (freshness + tag TLVs).

`ocsp_response`, `jwt_svid`, and `tls_material` (issue #6584) cover the
hand-rolled parsers and admission rules for hostile ASN.1, PEM, and JSON input.
Stapled OCSP responses and TLS material arrive from files, provider URIs,
Kubernetes Secrets, and the admin API. JWT-SVIDs and federated JWKS bundles
arrive through the Workload API. All three run in both lanes at the 64 KiB
fuzz input budget, as their own smoke loop, because their size bounds (64 KiB
OCSP, 8 KiB token, larger PEM) sit above the six-target loop's 4 KiB ceiling.
`jwt_svid` validates against a fixed bundle holding the public half of the
repository's synthetic `tests/fixtures/test_rsa_*.pem` test key. The deterministic
smoke proves that bundle is admitted and verifies a correctly signed token, so
fuzz inputs reach signature verification instead of stopping at authority
admission. Seeds are synthetic DER, PEM, and JSON under
`fuzz/corpus/{ocsp_response,jwt_svid,tls_material}/`. Every `valid_*` OCSP seed
must be accepted, every `jwks_valid_*` seed must be an accepted JWKS, and every
`valid_crl*` seed must be inside its window at the fixed instant
(`FUZZ_CRL_NOW_UNIX`).

Shared budgets and helpers live in `src/fuzz_support.rs`.

## Corpora

Seed only **synthetic boundary cases** under `fuzz/corpus/`. Never commit
production configs, JWTs, TLS material, or packet captures. The hosted workflow
rejects crash artifacts larger than 64 KiB before upload.

## Hosted CI

- **PR gate** (`ci.yml` → `Fuzz Smoke`): the locked `proptest` smoke tests
  (`cargo test --locked` in `fuzz/`). This is a required gate for full-mode
  pull requests and merge-queue runs whose changes match the `run_fuzz_smoke`
  path gate (see [ci_cd.md](ci_cd.md)); every other event, including the push
  to `main`, runs it unconditionally. It caches only the property build, at
  line-tables-only debuginfo, under the `fuzz-property-smoke` key, which only a
  push to `main` may write.
- **Bounded libFuzzer budget** (`.github/workflows/fuzz-smoke-main.yml` →
  `Fuzz sanitizer smoke`): six targets at `-runs=512`, `-max_total_time=8`,
  `-max_len=4096`, `-timeout=2`, `-rss_limit_mb=1024`, then `ocsp_response`,
  `jwt_svid`, and `tls_material` (issue #6584) and `datagram_client_address`
  (issue #4442) at the same bounds with `-max_len=65536`. It runs on every push
  to `main` and on manual `workflow_dispatch` only (#3902 moved it off
  `pull_request` for cost, #4238 off `merge_group` for blast radius; the bounds
  did not change). Every push to `main` gets its own run of its own commit:
  runs are serialized and never cancelled, and `queue: max` keeps pending runs
  queued instead of letting a newer push replace them, so a busy day builds a
  backlog rather than skipping commits. It is not a required check: until the 2026-11-09 test sweep
  it was a step of the required `Fuzz Smoke` job, where its ~55-minute
  sanitizer build kept main's serialized `CI` run open for 25–55 minutes after
  every other job had finished, while every target reached `-runs=512` in 0–2
  seconds. Its cache holds only the Cargo registry (`cache-targets: "false"`).
- **Scheduled sanitizer lane** (`.github/workflows/fuzz.yml`): single-job
  AddressSanitizer build of all ten targets (one shared compile with a bounded
  16 GiB `/mnt` swapfile and `cache-targets: "false"`), 300 s per target at
  `-max_len=65536`, bounded crash artifacts uploaded after size/count checks, a
  2048 MiB RSS cap, and 7-day retention. Every target runs even if an earlier
  target fails. Unchanged by #3902/#4238.

`cargo fuzz run` defaults to AddressSanitizer, so the bounded budget is a
sanitizer build in both libFuzzer lanes. That build, not the fuzzing, is the
cost (measured at `opt-level = 3`, before the build profile below): about 47
minutes for the first target plus about 8 minutes of serial per-target
rebuilds, for fewer than ten seconds of fuzzing in total. Caching the sanitizer
target directory did not help: rust-cache drops the `ferrum-edge` path dependency and every vendored patch crate, so a restore
(about three minutes for 7.2 GB) saved about three minutes of compile, and the
entry evicted `ci-standalone-cargo` on alternate main runs. The property gate
reuses compiler output only through `Swatinem/rust-cache` and installs no
compiler-cache wrapper (its never-persisted local sccache store measured 0 hits,
#7285); it clears every rustc-wrapper input, holds only `contents: read` and
uses no remote compiler-cache backend. Both smoke caches (`fuzz-property-smoke` and
`fuzz-sanitizer-smoke`) save only under the strict `save-if`
`${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}`: pull
requests (including same-repository PR refs and forks), `merge_group`, and
`workflow_dispatch` never publish one. The scheduled `fuzz.yml` lane keeps its
own frozen `fuzz-sanitized` registry-only cache (`cache-targets: "false"`),
saving only on scheduled `main` runs (`github.event_name == 'schedule' && github.ref == 'refs/heads/main'`).
The credential-bearing sccache GHA backend is never enabled. After a
successful property-smoke command the run logs `Fuzz property smoke seconds`,
and after a successful sanitizer budget `Fuzz sanitizer lane seconds`; both
echoes sit after their commands under `set -e`, so a failed or skipped
command emits no duration line. The property gate's closing report step runs
on every outcome: it prints the lane shape, a closing `--show-stats`, and the
on-disk cache size, and emits a warning annotation when sccache is
unavailable.

All three hosted shapes are byte-frozen by the trusted Cross build policy. The
`fuzz-smoke` job is admitted as an ordered list of generations with one-way
transitions (`CI_FUZZ_SMOKE_JOB_GENERATIONS`, currently one generation:
#7398's swap transition is retired);
`fuzz.yml` (`FUZZ_WORKFLOW`) and
`fuzz-smoke-main.yml` (`FUZZ_SANITIZER_SMOKE_WORKFLOW`) are whole-file
contracts; see [ci_cd.md](ci_cd.md#admitted-fuzz-smoke-generations).
Scheduling a new target therefore moves both whole-file freezes, a
trusted-policy change that no ordinary pull request can carry.

The fuzz crate links the main Ferrum Edge crate, whose Kafka dependency builds
`librdkafka` from source with OAuthBearer OIDC disabled (`-DWITH_CURL=0`).
Starting with `rdkafka 0.40` (`librdkafka 2.16.0`), the `WITH_OAUTHBEARER_OIDC`
preprocessor guard checks the macro's value rather than only whether it is
defined, so the fuzz workspace uses the exact same `rdkafka` feature set as
production without needing `curl-static`, ambient curl development headers, or a
nested Cargo configuration. The byte-frozen hosted workflows still install the
pinned `protobuf-compiler` build dependency.

## Local workflow (optional)

Local builds are not required; GitHub Actions is the gate. When investigating a
crash locally:

```bash
cd fuzz
rustup toolchain install nightly-2026-09-30
cargo install cargo-fuzz --locked --version 0.13.1
cargo fuzz run traceparent corpus/traceparent/ -- -runs=0   # replay seeds
cargo fuzz run traceparent -- -max_total_time=60
```

Use only synthetic inputs. Scrub artifacts before sharing; never copy production
traffic into `corpus/`.

## Crash promotion

1. Reproduce from the uploaded artifact with `cargo fuzz run <target> <artifact>`.
2. Minimize: `cargo fuzz tmin <target> <artifact>`.
3. Add the minimized input to `fuzz/corpus/<target>/` with a descriptive name.
4. Add a permanent regression test under `tests/unit/` or `fuzz/tests/` when the
   crash encodes a real bug fix.
5. Do not merge corpora that contain secrets or customer data.

## Toolchain pins

| Component | Pin |
|-----------|-----|
| Rust (fuzz) | `nightly-2026-09-30` (`fuzz/rust-toolchain.toml`) |
| `cargo-fuzz` | `0.13.1` (pinned in admitted CI workflows) |
| `libfuzzer-sys` | `0.4.9` (`fuzz/Cargo.toml`) |
| `proptest` (smoke only) | `1.6.0` (`fuzz/Cargo.toml` dev-dep) |

Production `rust-toolchain.toml` remains `stable`; fuzz dependencies stay isolated
in the `fuzz/` crate per `docs/dependency-policy.md`.

## Compile-time resource observations (#4694)

The push-to-main / manual sanitizer smoke step (`fuzz-smoke-main.yml`) emits `Fuzz build resources:` JSON records
to the hosted log during compilation and its sanitizer target run: samples 30
seconds apart, capped at 240 records and two hours, holding only numeric host
memory/swap, root-cgroup, and visible-process RSS counters (no process
arguments, environment, request bytes, or corpus data). A second, best-effort
channel emits at most nine notice annotations at first threshold crossings.
Thresholds only select diagnostic samples and never stop the build. Hard runner
loss can lose both channels, notices may be delayed or omitted while the step
is live, and missing records do not prove absence of memory pressure. RSS sums
double-count shared pages and root-cgroup counters may include other runner
processes, so no sample alone proves a rustc OOM; compare the final samples and
OOM counters with the runner's termination annotation.

Both sanitizer lanes add a bounded swap file under `/mnt` before building
(12 GiB in `fuzz-smoke-main.yml`, 16 GiB in the scheduled `fuzz.yml`), because the
AddressSanitizer release compile exceeds a 16 GiB RAM + 3 GiB swap runner (the
2026-10-01 observer sample recorded a 14.6 GiB rustc RSS peak; 2026-12-13 reached
15.3 GiB RSS plus 7.7 GiB active swap). Both then run
`.github/scripts/prewrite_snapshot_swap.sh`, which writes the file out on hosts
whose root is a device-mapper snapshot. Without that step such a host stalls when
the compile starts paging, and the run is lost (#8255, see
[Lost runners on snapshot-root hosts](ci_cd.md#lost-runners-on-snapshot-root-hosts)).
Provisioning fails visibly if allocation, activation or the write-out fails; toolchain, profile, sanitizer,
targets, and every libFuzzer bound are unchanged. Trial data and the scheduled
lane's failure history are on issue
[#4694](https://github.com/ferrum-edge/ferrum-edge/issues/4694).

### Sanitizer build profile

`cargo fuzz run` (cargo-fuzz 0.13.1) builds with `--release`, so both libFuzzer
lanes compile with `fuzz/Cargo.toml`'s `[profile.release]`. Cargo-fuzz already
passes `--config 'profile.release.debug="line-tables-only"'` plus ASan,
SanitizerCoverage, and `-Ccodegen-units=16`, without setting `-Copt-level`.
Even with the extra swap, the `opt-level = 3` build lost the smoke runner in
5 of 30 pushes to main: in run 44461627224 compiling the `ferrum-edge` library
peaked at 14.66 GiB largest-process RSS (with 2.33 GiB host swap used) and
9.26 GiB host swap used (with 12.53 GiB largest-process RSS) on a 15.6 GiB
runner, `MemAvailable` fell to 0.17 GiB, and that crate alone took 39 minutes
under ~48.6 GiB of swap I/O. The profile is now:

| Setting | Value | Why |
|---------|-------|-----|
| `[profile.release]` `opt-level` | `2` | Target dependencies and fuzz binaries stay optimized (host build scripts and proc macros keep Cargo's O0 default); they were never the memory peak |
| `[profile.release.package.ferrum-edge]` `opt-level` | `1` | Cuts the inlining/unrolling/vectorization IR growth in the `ferrum-edge` compilation (including the generic instances emitted there); O1 is ASan's usual floor for reasonable speed |
| `debug` | `"line-tables-only"` | Aligns direct Cargo builds with what cargo-fuzz 0.13.1 already passes to the hosted lanes, retaining file:line and inlined-frame data for ASan and libFuzzer stack traces |

An earlier branch trial (`workflow_dispatch` run 43900143614) confirmed that
`CARGO_BUILD_JOBS=2` with the existing `line-tables-only` debug level still
lost the runner.

Hosted measurements (2026-12-26, #8255) show that no profile setting brings the
compile below the runner's 16 GiB. "Peak" is the highest sum of memory in use and
swap in use in one sample:

| Setting for the `ferrum-edge` library | Peak | Swapped out in total |
|---|---|---|
| `opt-level = 1` (current) | 27.5 GiB | 45.7 GiB |
| `opt-level = 0` | 25.8 GiB | 13.6 GiB |
| `opt-level = 1`, `-Zmir-opt-level=0` | 27.5 GiB | 58.1 GiB |
| `opt-level = 1`, modules crate-private so that unreached code is dropped | 26.7 GiB | 37.7 GiB |
| `-Zhint-mostly-unused` (code generation left to each target) | over 30 GiB, swap full, build killed (2 of 2) | 21 to 22.4 GiB until then |

`-Ztime-passes` shows why. Type checking and borrow checking alone take rustc to
about 13.5 GiB resident at every optimization level, before any code generation.
Only a smaller crate would lower that. The lanes therefore depend on working swap.

`[profile.fuzz]` and `[profile.fuzz-with-sanitizer]` inherit `release`, including
the package override. Historical O3 timings showed headroom (the smoke's
`-runs=512` finished in 0–2 seconds per target against the 8 second cap), and
the scheduled lane is time-bounded, so slower execution lowers its execution
count; verify each target's `Done 512 runs` line and `Fuzz build resources:`
records in hosted runs of the new profile.
