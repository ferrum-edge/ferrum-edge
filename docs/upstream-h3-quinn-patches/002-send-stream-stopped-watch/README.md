# Patch 002 - h3-quinn `SendStream::stopped` watch

## Status

| Field | Value |
|---|---|
| Patch ID | 002-send-stream-stopped-watch |
| Target crate | `h3-quinn` |
| Target version | 0.0.12 (first written against 0.0.10; re-applied unchanged in substance) |
| State | **Applied via vendored crate at `vendor/h3-quinn-0.0.12-ferrum-patched`** |
| Upstream issue | [hyperium/h3#350](https://github.com/hyperium/h3/issues/350) (open, not ours). Deliberate fork ([policy](../../dependency-policy.md#deliberate-fork-policy-and-sla)) |
| Upstream PR | [hyperium/h3#404](https://github.com/hyperium/h3/pull/404) (open, not ours); its method takes `&mut self`, so it does not replace this patch |
| Tracks | Ferrum Edge H3 destination-permit release on per-stream cancel (#3775) |

Deliberate fork — re-affirmed 2026-12-23 by @jeremyjpj0916: h3-quinn 0.0.12 and main (059daa9) have no `STOP_SENDING` watch that works without exclusive access to the send stream; the open issue hyperium/h3#350 covers it, but the `&mut self` method of the open third-party pull request hyperium/h3#404 would not replace this patch.

## Why this directory exists

Quinn's `SendStream::stopped` is `&self` and returns a `'static` future. Stock
`h3-quinn` 0.0.10 and 0.0.12 do not implement h3's `SendStreamStopped` trait (added in
the sibling h3 patch 004), so a server cannot observe peer `STOP_SENDING` on
the response direction without exclusive send-stream access.

This patch implements `h3::quic::SendStreamStopped` for `SendStream` and
`BidiStream` by forwarding to `quinn::SendStream::stopped` as a statically
dispatched return-position `impl Future`. Associated-type `impl Trait` is
avoided so the crate stays on stable Rust. Return-position `impl Trait` in
traits requires Rust 1.75, so the vendored `h3` and `h3-quinn` manifests
declare `rust-version = "1.75"` (see h3 patch 004).

## Files

| File | Purpose |
|---|---|
| `issue.md` | Bug/API gap report for hyperium/h3. |
| `pr-description.md` | PR description for the API addition. |
| `h3-quinn-send-stream-stopped-watch.patch` | Unified diff for the vendored h3-quinn source change. |

## Upstream hand-off

Do not open a second issue; the thread is [hyperium/h3#350](https://github.com/hyperium/h3/issues/350).
hyperium accepts only
[human-written](../../dependency-policy.md#deliberate-fork-policy-and-sla)
issue and pull request text. `issue.md` and
`pr-description.md` are background, not text to paste.

## Retirement

Once `h3-quinn` ships a release whose `SendStream`/`BidiStream` expose an
equivalent `&self` + `'static` `stopped` watch:

1. Bump the workspace `h3-quinn` dependency to that release.
2. Keep the vendored crate until patch 001 is also retired (they share one vendor directory).
3. When both active h3-quinn patches are available upstream, remove the
   `h3-quinn` `[patch.crates-io]` entry (root, `fuzz/Cargo.toml` and
   `tests/performance/mesh/Cargo.toml`), regenerate the three lockfiles, and
   then delete `vendor/h3-quinn-0.0.12-ferrum-patched`.
4. Move this directory under
   `docs/upstream-h3-quinn-patches/_retired/002-send-stream-stopped-watch/`
   with a `STATUS.md` noting the upstream merge and release.
5. Keep Ferrum's destination-permit cancellation tests; drop the vendored-shape
   contract test, which retires with the vendor copy.
