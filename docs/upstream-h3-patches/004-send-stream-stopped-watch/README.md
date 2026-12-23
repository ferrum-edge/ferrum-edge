# Patch 004 - h3 `SendStreamStopped` watch

## Status

| Field | Value |
|---|---|
| Patch ID | 004-send-stream-stopped-watch |
| Target crate | `h3` |
| Target version | 0.0.9 (re-applied unchanged in substance when Ferrum moved from 0.0.8) |
| State | **Applied via vendored crate at `vendor/h3-0.0.9-ferrum-patched`** |
| Upstream issue | [hyperium/h3#350](https://github.com/hyperium/h3/issues/350) (open, not ours). Deliberate fork ([policy](../../dependency-policy.md#deliberate-fork-policy-and-sla)) |
| Upstream PR | [hyperium/h3#404](https://github.com/hyperium/h3/pull/404) (open, not ours); its method takes `&mut self`, so it does not replace this patch |
| Tracks | Ferrum Edge H3 destination-permit release on per-stream cancel (#3775) |

Deliberate fork — re-affirmed 2026-12-23 by @jeremyjpj0916: h3 0.0.9 and main (059daa9) have no `STOP_SENDING` watch that works without exclusive access to the send stream; the open issue hyperium/h3#350 covers it, but the `&mut self` method of the open third-party pull request hyperium/h3#404 would not replace this patch.

## Why this directory exists

After an H3 request body is complete (or while a streaming upload is still
being polled on the receive half), the gateway may block on backend response
headers. A client can `STOP_SENDING` the gateway's response direction without
closing the multiplexed QUIC connection. Stock `h3` 0.0.8 and 0.0.9 expose no way to
observe that signal without taking `&mut` on the send stream, which would
conflict with a concurrent receive-half poll on an unsplit bidi stream.

This patch adds `quic::SendStreamStopped`: a `&self` method that returns a
`'static` future via stable return-position `impl Future` (RPITIT). Quinn's
`SendStream::stopped` already has that shape; h3 needs the trait so
`server::RequestStream` can forward it through `FrameStream` / `BufRecvStream`
without exclusive send-stream access or a per-call boxed trait object. The
implemented scope is server-side only: the trait is implemented on the shared
inner `RequestStream` and the public server facade; the public client facade
has no `stopped` forwarder, and adding one is optional additional work, not
required by the Ferrum server cancellation use case. An
associated-type `impl Trait` (`type Stopped = impl Future`) is intentionally
avoided: that requires unstable `impl_trait_in_assoc_type`.

Return-position `impl Trait` in traits was stabilized in Rust 1.75, so this
trait syntax is the vendored source's compiler lower bound: both
`vendor/h3-0.0.9-ferrum-patched/Cargo.toml` and
`vendor/h3-quinn-0.0.12-ferrum-patched/Cargo.toml` declare
`rust-version = "1.75"`. That value is the RPITIT syntax floor of the local
source only, not a guarantee about any particular resolved dependency graph.
Ferrum's own `Cargo.lock` resolves Quinn 0.11.12, quinn-proto 0.11.19 and
quinn-udp 0.5.16, whose published manifests declare Rust 1.85, so the shipped
graph needs at least that compiler. h3-quinn's caret `quinn = "0.11.7"`
requirement can select older Quinn releases; building these packages on 1.75
needs its own compatible dependency resolution (for example Cargo's
MSRV-aware resolver), which Ferrum does not test.

## Files

| File | Purpose |
|---|---|
| `issue.md` | API-gap report for hyperium/h3. |
| `pr-description.md` | PR description for the API addition. |
| `h3-send-stream-stopped-watch.patch` | Unified diff against stock `h3` 0.0.9, stacked on the lower-numbered active patches (apply 002–005, then 007, in order). |

## Upstream hand-off

Do not open a second issue; the thread is [hyperium/h3#350](https://github.com/hyperium/h3/issues/350).
hyperium accepts only
[human-written](../../dependency-policy.md#deliberate-fork-policy-and-sla)
issue and pull request text. `issue.md` and
`pr-description.md` are background, not text to paste.

## Retirement

Once `hyperium/h3` releases a version with equivalent API:

1. Bump the workspace `h3` dependency to that release.
2. Keep the vendored h3 crate until patches 002, 003, 005, and 007 are also retired (co-retirement group `h3-all`).
3. When all active h3 patches are available upstream, remove the h3 `[patch.crates-io]` entry (root, `fuzz/Cargo.toml` and `tests/performance/mesh/Cargo.toml`), regenerate the three lockfiles, and then delete `vendor/h3-0.0.9-ferrum-patched` ([retirement procedure](../../dependency-policy.md#retiring-a-vendored-patch)).
4. Move this directory under `docs/upstream-h3-patches/_retired/004-send-stream-stopped-watch/` with a `STATUS.md` noting the upstream merge and release.
5. Keep Ferrum's destination-permit cancellation tests; they should continue to pass against the registry crate.
