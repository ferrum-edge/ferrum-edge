# Reproducible Hyper patch stack

Ferrum vendors Hyper **1.10.0** from the published
[`hyper-1.10.0.crate`](https://static.crates.io/crates/hyper/hyper-1.10.0.crate)
archive, not from a moving upstream branch. The crates.io index pins its SHA-256
as `eb92f162bf56536459fc83c79b974bb12837acfed43d6bc370a7916d0ae15ecc`.
The archive's `.cargo_vcs_info.json` identifies upstream revision
`79dbab620bf14b96cd5d53a60ca35d7fe2ddbaf1` and includes `dirty: true`.
The pinned archive, rather than a clean checkout of that revision, is the
source baseline; the verifier records and checks this published marker.

Apply the complete diffs in [`series`](series) order, from the extracted crate
root. Each patch is based on the output of all preceding patches:

| Patch | Baseline | Purpose |
|---|---|---|
| [001](001-upgraded-h2-connect-error-reset/README.md) | Published Hyper 1.10.0 | Reset failed upgraded HTTP/2 CONNECT streams |
| [002](002-min-data-frame-capacity/README.md) | Hyper 1.10.0 + 001 | Pending body chunk foundation, positive-capacity progress and regressions |
| [003](003-greedy-h1-read/README.md) | Hyper 1.10.0 + 001 + 002 | HTTP/1 read-ahead and upgrade error handoff |
| [004](004-h2-body-write-timeout/README.md) | Hyper 1.10.0 + 001 + 002 + 003 | HTTP/2 request-body write-stall bound |
| [005](005-h2-small-window-coalescing/README.md) | Hyper 1.10.0 + 001 + 002 + 003 + 004 | Coalesce DATA frames cut from small HTTP/2 window increments |
| [006](006-h2-stream-termination-origin/README.md) | Hyper 1.10.0 + 001 + 002 + 003 + 004 + 005 | Publish why an HTTP/2 server stream ended while its service future is dropped |
| [007](007-h2-request-body-deadline/README.md) | Hyper 1.10.0 + 001 + 002 + 003 + 004 + 005 + 006 | Absolute HTTP/2 client request-body deadline that resets the stream whatever the body pipe is parked on |
| [008](008-h2-response-write-timeout/README.md) | Hyper 1.10.0 + 001–007 | HTTP/2 server response-body bound on a closed client flow-control window |
| [009](009-h2-client-conn-task-box/README.md) | Hyper 1.10.0 + 001–008 | Box the HTTP/2 client connection task so per-request client futures are not sized by it |
| [010](010-h2-connect-content-length-stream-reset/README.md) | Hyper 1.10.0 + 001–009 | Reset only the stream on HTTP/2 CONNECT with nonzero Content-Length instead of closing the connection |
| [011](011-h1-flush-buffered-write-before-yield/README.md) | Hyper 1.10.0 + 001–010 | Flush HTTP/1 bytes buffered during the `poll_loop` write re-check before yielding (backport of [hyperium/hyper#4143](https://github.com/hyperium/hyper/pull/4143)) |
| [012](012-h1-closing-dispatcher-releases-body/README.md) | Hyper 1.10.0 + 001–011 | Stop re-polling the HTTP/1 write side once the dispatcher is closing, so a canceled request finishes and drops its body (backport of [hyperium/hyper#4086](https://github.com/hyperium/hyper/pull/4086)) |
| [013](013-h2-drain-dispatch-on-close/README.md) | Hyper 1.10.0 + 001–012 | Cancel queued HTTP/2 requests before the client dispatcher ends, so a request sent while the connection closes cannot wait forever (backport of [hyperium/hyper#4242](https://github.com/hyperium/hyper/pull/4242)) |

Patch 002 supplies `pending_data`; patches 004 and 005 build on it, and patch
008 applies patch 004's write-stall timer to the server's response pipe. Patch 002
is a complete diff from its stated baseline, replacing the former incremental
correction that required the old fixed-minimum patch and patch 004 first.
No stage reinstates the unsafe 1 KiB send-capacity threshold; patch 005's
coalescing wait is bounded, so every positive window still makes progress.
For response pipes and uploads without a write-stall timeout, patch 005 can
hand over the whole chunk when assigned window covers it, even if the
per-stream send buffer limits capacity; a pipe carrying
`Http2BodyWriteTimeout` keeps splitting at capacity so unsent chunk bytes
remain owned and timed by the pipe. Patch 008's server response bound keeps the
whole-chunk path: it times only a closed window, and leaves bytes waiting on
the transport to the bound below hyper. Telling window from send buffer apart
uses the vendored h2's `SendStream::capacity_and_assigned()`
([h2 patch 003](../upstream-h2-patches/003-assigned-send-capacity/README.md)).
Against stock h2 the stack still builds and patch 005 falls back to splitting
at `capacity()`.

## Hosted reconstruction gate

The **Dependency Audit (cargo-deny)** job in
[CI](../../.github/workflows/ci.yml) downloads and checks the pinned archive,
then runs [the reconstruction verifier](../../.github/scripts/verify_hyper_patch_stack.py)
before Cargo touches the vendor tree. It applies all thirteen patches with
`git apply` to a fresh extracted crate. It neither formats the result nor
copies source from `vendor/` over it.

The verifier requires the complete file sets to match for all shipped Hyper
files: `src/**`, `Cargo.toml`, `LICENSE` and `README.md`. Those are the 70 files
currently retained in `vendor/hyper-1.10.0-ferrum-patched/`. Upstream packaging
files, examples and upstream integration tests outside that retained set are
not shipped by this vendor copy. Every retained file, including untouched
source, must match both the vendor bytes exactly and the LF-normalized SHA-256
in [`VENDOR_INTEGRITY.sha256`](../../vendor/VENDOR_INTEGRITY.sha256). Missing,
extra or drifted source fails the gate. The verifier's hosted self-tests cover
order/completeness, an incremental patch with a missing foundation, archive
path/link rejection, untouched-file drift, byte differences and manifest drift.

CI retains the pinned archive, application log, patch hashes, upstream revision
and reconstructed source hashes as `hyper-patch-stack-<SHA>-<attempt>` evidence.
Artifact-only changes and verifier changes select this job through the CI
planner without depending on skipped Rust build artifacts, so syntax-only patch
parsing cannot stand in for reconstruction.
The #5912 refresh ports the complete stack to the published 1.10.0 source.
The required `dependency-audit` job reconstructs this archive and the reqwest
archive before Cargo runs, and checks committed lockfiles against the security
floors. See [dependency policy](../dependency-policy.md#security-floor-pins).

## Lifecycle

The current progress implementation is a deliberate fork paired with patches
004 and 005. [Hyper #4212](https://github.com/hyperium/hyper/pull/4212) closed unmerged
on 2026-10-04; it is historical evidence, not a release-adoption prerequisite.
See [patch 002's retirement plan](002-min-data-frame-capacity/README.md#retirement-plan)
and [the lifecycle inventory](../vendored-patch-lifecycle.json). The receiver's
adaptive DATA-frame budget fix shipped upstream as
[h2 #965](https://github.com/hyperium/h2/pull/965) in h2 0.4.20 (formerly
Ferrum h2 patch 002, retired when Ferrum adopted 0.4.20).
