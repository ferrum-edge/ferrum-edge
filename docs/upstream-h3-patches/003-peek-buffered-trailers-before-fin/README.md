# Patch 003 - h3 buffered trailers before FIN

## Status

| Field | Value |
|---|---|
| Patch ID | 003-peek-buffered-trailers-before-fin |
| Target crate | `h3` |
| Target version | 0.0.9 (re-applied unchanged in substance when Ferrum moved from 0.0.8) |
| State | **Applied via vendored crate at `vendor/h3-0.0.9-ferrum-patched`** |
| Upstream issue | _Deliberate fork — unfiled upstream (see hand-off below + [policy](../../dependency-policy.md#deliberate-fork-policy-and-sla))_ |
| Upstream PR | _Deliberate fork — unfiled upstream; no published fork ref yet (see hand-off below + [policy](../../dependency-policy.md#deliberate-fork-policy-and-sla))_ |
| Tracks | Ferrum Edge delayed-FIN backend trailer preservation (#1948) |

## Why this directory exists

`RequestStream::poll_recv_trailers` currently waits for the terminal QUIC stream
FIN after it has received trailer HEADERS. That preserves h3's validation rule:
after trailers, another known frame is a protocol error. However, applications
that bound their post-body trailer wait with a timeout cannot recover trailers
that h3 has already buffered internally when the backend delays FIN past that
timeout.

Ferrum Edge needs that recovery for complete H3 backend responses whose trailer
HEADERS arrive on time but whose FIN is delayed. Without an API to inspect the
already-buffered trailer block, the gateway must either keep waiting beyond
`backend_read_timeout_ms` or finish the response without trailers.

This patch adds `peek_recv_trailers()` on client and server request streams. It
decodes a clone of the internally buffered trailer block, does not consume it,
and does not alter normal `poll_recv_trailers` validation for callers that keep
polling until FIN.

## Trailer read after an interrupted body (h3 0.0.9)

The patch also changes `FrameStream::poll_next_frame` (`src/frame.rs`). A frame
header requested while a DATA payload is still unfinished now returns
`FrameStreamError::UnexpectedEnd` (an `H3_FRAME_ERROR` "incomplete frame",
unless the connection already carries an error). Previously this was an
assertion that the caller had drained the payload.

Ferrum reaches that state legitimately. A response whose received byte count
already satisfies its `content-length` is recovered as complete when the
connection closes gracefully, and the gateway then reads trailers. If the close
interrupted a DATA frame, the read must report an incomplete stream. On a
gracefully closed connection the stored connection error is returned, which
Ferrum treats as "no trailers".

Upstream's `poll_next_reamining_data` test now asserts the error instead of
the assertion message. It runs in the `Vendored Patch Regressions` job
(`--lib frame`).

## Files

| File | Purpose |
|---|---|
| `issue.md` | Bug/API gap report for hyperium/h3. |
| `pr-description.md` | PR description for the API addition. |
| `h3-peek-buffered-trailers.patch` | Unified diff against stock `h3` 0.0.9, stacked on the lower-numbered active patches (apply 002–005, then 007, in order). |

## Hand-off - how to file upstream

1. Open an upstream issue in `hyperium/h3` using `issue.md`.
2. Replace the `Fixes #NNN` placeholder in `pr-description.md`.
3. Apply `h3-peek-buffered-trailers.patch` to an h3 checkout and run `cargo test -p h3`.
4. Push a fork branch, for example `feat/peek-buffered-trailers-before-fin`.
5. Open the PR with `pr-description.md` and update this README with the issue and PR numbers.

## Retirement

Once `hyperium/h3` releases a version with equivalent API:

1. Bump the workspace `h3` dependency to that release.
2. Keep the vendored h3 crate until patches 002, 004, 005, and 007 are also retired (co-retirement group `h3-all`).
3. When all active h3 patches are available upstream, remove the h3 `[patch.crates-io]` entry (root, `fuzz/Cargo.toml` and `tests/performance/mesh/Cargo.toml`), regenerate the three lockfiles, and then delete `vendor/h3-0.0.9-ferrum-patched` ([retirement procedure](../../dependency-policy.md#retiring-a-vendored-patch)).
4. Move this directory under `docs/upstream-h3-patches/_retired/003-peek-buffered-trailers-before-fin/` with a `STATUS.md` noting the upstream merge and release.
5. Keep Ferrum's delayed-FIN trailer regression tests; they should continue to pass against the registry crate.
