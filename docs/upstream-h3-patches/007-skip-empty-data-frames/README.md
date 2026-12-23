# Patch 007 - h3 empty DATA frames do not end a body

## Status

| Field | Value |
|---|---|
| Patch ID | 007-skip-empty-data-frames |
| Target crate | `h3` |
| Target version | 0.0.9 |
| State | **Applied via vendored crate at `vendor/h3-0.0.9-ferrum-patched`** |
| Upstream issue | _Deliberate fork — unfiled upstream (see hand-off below + [policy](../../dependency-policy.md#deliberate-fork-policy-and-sla))_ |
| Upstream PR | _Deliberate fork — unfiled upstream; no published fork ref yet (see hand-off below + [policy](../../dependency-policy.md#deliberate-fork-policy-and-sla))_ |
| Tracks | Ferrum Edge HTTP/3 uploads and backend responses that contain an empty DATA frame |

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
ended WebSocket and CONNECT-UDP tunnels over HTTP/3. An empty frame directly
before FIN or before trailers worked by accident.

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
| `issue.md` | Bug report for hyperium/h3. |
| `pr-description.md` | PR description for the fix. |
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

## Hand-off - how to file upstream

1. Open an upstream issue in `hyperium/h3` using `issue.md`.
2. Replace the `Fixes #NNN` placeholder in `pr-description.md`.
3. Apply `h3-skip-empty-data-frames.patch` to an h3 checkout and run `cargo test -p h3`.
4. Push a fork branch, for example `fix/skip-empty-data-frames`.
5. Open the PR with `pr-description.md` and update this README with the issue and PR numbers.

## Retirement

Once `hyperium/h3` releases a version whose `recv_data` reads past empty DATA
frames within a per-poll bound:

1. Bump the workspace `h3` dependency to that release.
2. Keep the vendored h3 crate until patches 002, 003, 004, and 005 are also retired (co-retirement group `h3-all`).
3. When all active h3 patches are available upstream, remove the h3 `[patch.crates-io]` entry (root, `fuzz/Cargo.toml` and `tests/performance/mesh/Cargo.toml`), regenerate the three lockfiles, and then delete `vendor/h3-0.0.9-ferrum-patched` ([retirement procedure](../../dependency-policy.md#retiring-a-vendored-patch)).
4. Move this directory under `docs/upstream-h3-patches/_retired/007-skip-empty-data-frames/` with a `STATUS.md` noting the upstream merge and release.
5. Keep the functional tests; they should continue to pass against the registry crate.
