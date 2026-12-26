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
| `datagram_client_address` | Datagram PROXY v2 DGRAM header + auth/freshness TLV walk + freshness record decode | 512-byte address-block cap, 64 KiB fuzz input | Fail closed; bounded TLV walk; at most one auth and freshness TLV (either may be absent; duplicates refused); valid lengths and freshness encoding when present; no secret/tag/sequence/address output |
| `mesh_udp_frame` | HBONE datagram framing | 64 KiB input, 256 frames/invocation | Length prefix bounded; encode/decode round-trip |
| `k8s_crd` | Istio/Gateway API JSON → translation | 32 objects, depth 64 | Fail-closed translation errors |
| `plugin_config` | Representative plugin JSON validation (one selector byte followed by JSON) | depth 64 | `validate_plugin_config` never panics |
| `ocsp_response` | Hand-rolled stapled-OCSP DER grammar (`tls::ocsp::validate_structure_with_policy`), under both the interoperable and the FIPS-enforced profile | 64 KiB (`MAX_OCSP_RESPONSE_BYTES`, equal to the fuzz input budget) | No panic; an accepted response reports the input length and 1–64 `SingleResponse` entries; FIPS acceptance implies interoperable acceptance with the same structure |
| `jwt_svid` | JWT-SVID strict duplicate-key-refusing JSON parser, compact-token validator, authority PEM admission, and external JWKS bundle admission (one selector byte, then mode-specific bytes; see `fuzz_support::FUZZ_JWT_SVID_MODES`) | 8 KiB token, 4 KiB segment, 64 KiB fuzz input | No panic; no token validates against the fixed fuzz bundle without the authority's signature; an accepted JWKS republishes and re-admits to the same keys |
| `tls_material` | PEM certificate-bundle and private-key admission (`parse_pem_certificate_bundle`, `parse_pem_private_key`) and CRL window classification (`classify_crl_window`) for PEM bundles and single DER records (selector byte; see `fuzz_support::FUZZ_TLS_MATERIAL_MODES`) | 64 KiB fuzz input, 64 CRL records per input | No panic; an accepted bundle holds 1–4096 records; a CRL admitted at the fixed instant reports a later `nextUpdate` |

The `datagram_client_address` target parses attacker-controlled UDP bytes
entirely **before** the MAC decision (issue #4442). Its entry point walks the header, both
application-reserved TLVs (`0xE0` authentication tag, `0xE1` freshness record),
and — when a freshness TLV is present — the fixed-length freshness value.
The structural parser the target exercises permits either TLV to be absent
and refuses a duplicate or wrong-length occurrence of each; it does not
require presence. Presence and authentication are enforced separately by the
configured runtime gate (the authentication-required branch verifies the tag
and requires freshness), so structural acceptance of an unauthenticated
envelope here is deliberate and is not an authentication decision.

The sanitizer lane runs it at `-max_len=65536`, the target's documented 64 KiB
budget (`fuzz_support::MAX_FUZZ_INPUT_BYTES`).

The synthetic corpus covers valid IPv4/IPv6 DGRAM envelopes, `LOCAL` and
`AF_UNSPEC`, an unsupported (`AF_UNIX`) and an undefined address family, a
truncated header, a TLV whose declared length runs past the address block,
duplicate authentication and duplicate freshness TLVs, a wrong-length freshness
value, and an authenticated-shape envelope (freshness + tag TLVs).

`ocsp_response`, `jwt_svid`, and `tls_material` (issue #6584) cover the
hand-rolled parsers and admission rules for hostile ASN.1, PEM, and JSON input.
Stapled OCSP responses and TLS material arrive from files, provider URIs,
Kubernetes Secrets, and the admin API. JWT-SVIDs and federated JWKS bundles
arrive through the Workload API. All three run at the 64 KiB fuzz input budget.
That covers the 64 KiB OCSP and 8 KiB token bounds, but not the PEM ones: the
parser accepts up to 4 MiB and 4096 certificate records. `tls_material` uses one
byte as its selector, so it reaches PEM inputs of at most 65,535 bytes. The
deterministic smoke checks the record limit on its own (4096 accepted, 4097
refused). No fuzz lane reaches the 4 MiB limit.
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

Two lanes run the fuzz crate. Only the scheduled one uses a sanitizer:

- **PR gate** (`ci.yml` → `Fuzz Smoke`): the locked `proptest` smoke tests
  (`cargo test --locked` in `fuzz/`). This is a required gate for full-mode
  pull requests and merge-queue runs whose changes match the `run_fuzz_smoke`
  path gate (see [ci_cd.md](ci_cd.md)); every other event, including the push
  to `main`, runs it unconditionally. It caches only the property build, at
  line-tables-only debuginfo, under the `fuzz-property-smoke` key, which only a
  push to `main` may write.
- **Scheduled sanitizer lane** (`.github/workflows/fuzz.yml`): single-job
  AddressSanitizer build of all ten targets (one shared compile with a bounded
  16 GiB `/mnt` swapfile and `cache-targets: "false"`), 300 s per target at
  `-max_len=65536`, bounded crash artifacts uploaded after size/count checks, a
  2048 MiB RSS cap, and 7-day retention. Every target runs even if an earlier
  target fails. It runs every Monday and by hand. It is not a required check.

A bug that only a sanitizer or a longer run finds can therefore take up to a week
to show after it reaches `main`. Start the lane by hand when that is too late, for
example before a release:

```bash
gh workflow run fuzz.yml
```

Until 2026-12-26 a separate run on every push to `main` built the same targets for
about an hour and then fuzzed them for less than ten seconds in total (#8255).

Do not cache the sanitizer target directory: rust-cache drops the `ferrum-edge`
path dependency and every vendored patch crate, so a restore of 7.2 GB saved about
three minutes of compile, and the entry evicted `ci-standalone-cargo`. The property gate
reuses compiler output only through `Swatinem/rust-cache` and installs no
compiler-cache wrapper (its never-persisted local sccache store measured 0 hits,
#7285); it clears every rustc-wrapper input, holds only `contents: read` and
uses no remote compiler-cache backend. Its `fuzz-property-smoke` cache saves only
under the strict `save-if`
`${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}`: pull
requests (including same-repository PR refs and forks), `merge_group`, and
`workflow_dispatch` never publish it. The scheduled `fuzz.yml` lane keeps its
own frozen `fuzz-sanitized` registry-only cache (`cache-targets: "false"`),
saving only on scheduled `main` runs (`github.event_name == 'schedule' && github.ref == 'refs/heads/main'`).
The credential-bearing sccache GHA backend is never enabled. After a
successful property-smoke command the run logs `Fuzz property smoke seconds`. A
failed or skipped command emits no such line. The property gate's closing report step runs
on every outcome: it prints the lane shape, a closing `--show-stats`, and the
on-disk cache size, and emits a warning annotation when sccache is
unavailable.

Both hosted shapes are byte-frozen by the trusted Cross build policy. The
`fuzz-smoke` job is admitted as an ordered list of generations with one-way
transitions (`CI_FUZZ_SMOKE_JOB_GENERATIONS`, currently one generation), and
`fuzz.yml` (`FUZZ_WORKFLOW`) is a whole-file contract; see
[ci_cd.md](ci_cd.md#admitted-fuzz-smoke-generations). Scheduling a new target
therefore changes a frozen file, which no ordinary pull request can carry.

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

## Memory of the sanitizer build

The sanitizer lane adds a bounded 16 GiB swap file under `/mnt` before building,
because the AddressSanitizer release compile needs far more than the runner's
16 GiB of RAM and 3 GiB of swap. It then runs
`.github/scripts/prewrite_snapshot_swap.sh`, which writes the file out on hosts
whose root is a device-mapper snapshot. An unwritten swap file on such a host is
the suspected cause of the lost runs (#8255, see
[Fuzz lane runner losses](ci_cd.md#fuzz-lane-runner-losses-2026-11)).
Provisioning fails visibly if allocation, activation or the write-out fails.

The lane does not record memory use. The figures below come from the resource
records of the removed push-to-main lane. Earlier trial data is on issue
[#4694](https://github.com/ferrum-edge/ferrum-edge/issues/4694).

### Sanitizer build profile

`cargo fuzz run` (cargo-fuzz 0.13.1) builds with `--release`, so the libFuzzer
lane compiles with `fuzz/Cargo.toml`'s `[profile.release]`. Cargo-fuzz already
passes `--config 'profile.release.debug="line-tables-only"'` plus ASan,
SanitizerCoverage, and `-Ccodegen-units=16`, without setting `-Copt-level`.
Even with the extra swap, the `opt-level = 3` build lost the push-to-main runner in
5 of 30 pushes to main: in run 44461627224 compiling the `ferrum-edge` library
peaked at 14.66 GiB largest-process RSS (with 2.33 GiB host swap used) and
9.26 GiB host swap used (with 12.53 GiB largest-process RSS) on a 15.6 GiB
runner, `MemAvailable` fell to 0.17 GiB, and that crate alone took 39 minutes
under ~48.6 GiB of swap I/O. The profile is now:

| Setting | Value | Why |
|---------|-------|-----|
| `[profile.release]` `opt-level` | `2` | Target dependencies and fuzz binaries stay optimized (host build scripts and proc macros keep Cargo's O0 default); they were never the memory peak |
| `[profile.release.package.ferrum-edge]` `opt-level` | `1` | Cuts the inlining/unrolling/vectorization IR growth in the `ferrum-edge` compilation (including the generic instances emitted there); O1 is ASan's usual floor for reasonable speed |
| `debug` | `"line-tables-only"` | Aligns direct Cargo builds with what cargo-fuzz 0.13.1 already passes to the hosted lane, retaining file:line and inlined-frame data for ASan and libFuzzer stack traces |

An earlier branch trial (`workflow_dispatch` run 43900143614) confirmed that
`CARGO_BUILD_JOBS=2` with the existing `line-tables-only` debug level still
lost the runner.

Hosted measurements (2026-12-26, #8255) show that no profile setting brings the
compile below the runner's 16 GiB. "Peak" is the highest sum of memory in use and
swap in use in one sample:

| Setting for the `ferrum-edge` library | Peak | Swapped out in total |
|---|---|---|
| `opt-level = 1` (current) | 27.5 GiB | 45.7 GiB |
| `opt-level = 0` | 25.8 GiB | 14.6 GiB |
| `opt-level = 1`, `-Zmir-opt-level=0` | 27.5 GiB | 58.1 GiB |
| `opt-level = 1`, modules crate-private so that unreached code is dropped | 26.7 GiB | 37.7 GiB |
| `-Zhint-mostly-unused` (code generation left to each target) | over 30 GiB, swap full, build killed (2 of 2) | 21 to 22.4 GiB until then |

`-Ztime-passes` shows why. Type checking and borrow checking alone take rustc to
about 13.5 GiB resident at every optimization level, before any code generation.
Only a smaller crate would lower that. The lane therefore depends on working swap.

`[profile.fuzz]` and `[profile.fuzz-with-sanitizer]` inherit `release`, including
the package override. The lane is time-bounded, so slower execution lowers its
execution count.
