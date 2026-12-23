# Patch 007 - h3 empty DATA frames do not end a body

## Status

| Field | Value |
|---|---|
| Patch ID | 007-skip-empty-data-frames |
| Target crate | `h3` |
| Target version | 0.0.9 |
| State | **Applied via vendored crate at `vendor/h3-0.0.9-ferrum-patched`** |
| Upstream issue | [hyperium/h3#372](https://github.com/hyperium/h3/issues/372) (third-party, open since 2026-10-16) |
| Upstream PR | [hyperium/h3#373](https://github.com/hyperium/h3/pull/373) (third-party, open since 2026-10-16) |
| Tracks | Ferrum Edge HTTP/3 bodies that contain an empty DATA frame ([#8236](https://github.com/ferrum-edge/ferrum-edge/issues/8236)) |

## Upstream

A third party reported the same defect (#372) and proposed the same change
(#373: `if` to `while` in `poll_recv_data`). Both are open. The weekly lifecycle
poll watches #373.

#373 has no per-poll bound: one poll reads every empty frame that is ready. This
patch adds the bound, so **merging #373 alone does not retire it**. When #373
merges, the weekly check goes red. Record that here, and reduce this patch to
the bound once Ferrum moves to an h3 release that contains #373.

Do not file a separate upstream issue or PR.

## Why this directory exists

RFC 9114 §7.2.1 puts no lower limit on the length of a DATA frame, and §4.1
allows any number of them in a body. A zero-length DATA frame is therefore
valid anywhere in it.

`RequestStream::poll_recv_data` in stock h3 0.0.9 reads a DATA frame header and
then asks `FrameStream::poll_data` for the payload. An empty frame has none, so
`poll_data` returns `Ok(None)`. Callers of `recv_data` read `None` as the end of
the body. For `DATA("a"), DATA(""), DATA("b"), FIN` this meant:

- with a `content-length`, Ferrum refused the valid message as malformed;
- without one, the body ended after `a`, and the trailer read that follows met
  `DATA("b")`. That is `H3_FRAME_UNEXPECTED`, a connection error, so every other
  request on the connection failed too.

This applied to client uploads and to responses from an HTTP/3 backend, and it
ended WebSocket and CONNECT-UDP tunnels over HTTP/3. A CORS preflight with a body
behind an empty DATA frame passed the check that it has no body. A single empty
frame directly before FIN or before trailers worked by accident.

## What the patch changes

`poll_recv_data` (`src/connection.rs`) reads on to the next frame while no
payload is pending. The caller never sees an empty chunk. FIN, trailers, resets,
truncated frames and unexpected frames take the same arms as before.

One poll takes at most 64 frames. After that it wakes its own task and returns
`Pending`, so a peer that sends a long run of empty frames cannot hold the
executor. `FrameStream::poll_next_frame` bounds its decode steps the same way.

A body now ends only at FIN, trailers or an error. A sender that finishes with
an empty DATA frame but never sends FIN is waited for like any other open body.

## Files

| File | Purpose |
|---|---|
| `h3-skip-empty-data-frames.patch` | Unified diff against stock `h3` 0.0.9, stacked on the lower-numbered active patches (apply 002–005, then 007, in order). Includes the raw-wire tests in `src/frame.rs`. |

## Tests

- `src/frame.rs`, `ferrum_*` tests under "Empty DATA frames in a body": empty
  frames first, in the middle, in a row, before FIN and before trailers; a run
  longer than the per-poll bound; truncated frames, an unexpected frame and a
  reset after an empty frame. The `Vendored Patch Regressions` job runs them
  (`--lib frame`).
- `tests/functional/functional_h3_malformed_request_test.rs`
  (`h3_empty_data_frames_*`): uploads through the gateway to an HTTP/1.1 and an
  HTTP/3 backend, and a response from an HTTP/3 backend.
- `tests/functional/functional_grpc_plugins_test.rs`
  (`h3_preflight_with_a_body_behind_an_empty_data_frame_is_refused`).

## Retirement

Once `hyperium/h3` releases a version whose `recv_data` reads past empty DATA
frames within a per-poll bound:

1. Bump the workspace `h3` dependency to that release.
2. Keep the vendored h3 crate until patches 002, 003, 004, and 005 are also retired (co-retirement group `h3-all`).
3. When all active h3 patches are available upstream, remove the h3 `[patch.crates-io]` entry (root, `fuzz/Cargo.toml` and `tests/performance/mesh/Cargo.toml`), regenerate the three lockfiles, and then delete `vendor/h3-0.0.9-ferrum-patched` ([retirement procedure](../../dependency-policy.md#retiring-a-vendored-patch)).
4. Move this directory under `docs/upstream-h3-patches/_retired/007-skip-empty-data-frames/` with a `STATUS.md` noting the upstream merge and release.
5. Keep the functional tests; they should continue to pass against the registry crate.
