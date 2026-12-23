# Patch 005 - h3 configurable receive-side HEADERS/PUSH_PROMISE/SETTINGS frame ceiling

## Status

| Field | Value |
|---|---|
| Patch ID | 005-max-buffered-frame-len |
| Target crate | `h3` |
| Target version | 0.0.9 (first written against 0.0.8; narrowed when Ferrum moved to 0.0.9) |
| State | **Applied via vendored crate at `vendor/h3-0.0.9-ferrum-patched`** |
| Upstream issue | Reported privately to hyperium (security advisory report, 2026-11-14); no public upstream issue while the report is under embargo (see hand-off below) |
| Upstream PR | _None yet — no published fork ref; the fix is offered once the maintainers accept the report (see hand-off below)_ |
| Tracks | Ferrum Edge HTTP/3 unauthenticated declared-frame-length OOM (#4261) |

## Why this directory exists

### What h3 0.0.9 fixed, and what it left

h3 0.0.9 closed the unbounded declaration described below. `proto/frame.rs`
now refuses a HEADERS or PUSH_PROMISE frame declaring more than 1 MiB
(`MAX_ENCODED_FIELD_FRAME`), a SETTINGS frame declaring more than 64 KiB
(`MAX_RECEIVED_SETTINGS`), and a CANCEL_PUSH / GOAWAY / MAX_PUSH_ID frame
outside 1–8 bytes. It refuses each with `FrameError::ExcessiveLoad` →
`H3_EXCESSIVE_LOAD` before arming accumulation. Unknown frame types are
skipped by streaming: the decoder counts the declared length down
(`skip_remaining`) without retaining bytes, under a per-connection
ignored-frame budget of 16 MiB/s and 4096 frames.

Those limits are fixed. Every request stream an unauthenticated peer opens may
still park up to 1 MiB of HEADERS payload before anything is decoded. That is
about 16x Ferrum's default HTTP/3 ceiling (2x `FERRUM_MAX_HEADER_SIZE_BYTES`),
and the upstream limit cannot follow a smaller operator header policy. The
patch therefore survives in a narrower form: a builder-configured ceiling that
can only **narrow** upstream's per-type limits, never widen them.

### The original 0.0.8 defect (fixed upstream in 0.0.9)

Stock `h3` 0.0.8 never bounds the **declared** payload length of a non-`DATA`
frame. `Frame::decode` returns `FrameError::Incomplete(2 + len)` for any frame
whose payload has not fully arrived, `FrameDecoder` stores that as its
`expected` accumulation target, and `FrameStream::poll_next` then keeps pulling
QUIC chunks into an unbounded `BufList` until `remaining() >= expected`.

QUIC flow control does not bound that accumulation. `stream_receive_window` and
`receive_window` cap the bytes *in flight*; every poll here **consumes** from
the stream, which re-grants credit. So an unauthenticated peer can complete the
handshake, open one request stream, write frame type `0x01` (HEADERS) followed
by a varint length of `0x3FFF_FFFF_FFFF_FFFF`, and stream arbitrary bytes.
`accept()` never returns and memory grows linearly with the attacker's
bandwidth until the process is OOM-killed. `max_idle_timeout` does not help:
the peer is active, not idle.

The same shape works with:

- any **unknown** frame type — the `buf.advance(len)` skip arm is only reached
  *after* the whole frame is buffered, so "ignore it" still means "buffer it";
- the peer's **unidirectional control stream**, where SETTINGS and GOAWAY are
  decoded by an identically unbounded `FrameDecoder`.

## What the patch changes (h3 0.0.9 shape)

- `proto/frame.rs` gains `Frame::decode_bounded(buf, max_buffered_frame_len)`.
  `Frame::decode` delegates to it with `u64::MAX`, so stock behaviour is
  preserved for callers that do not opt in. The HEADERS/PUSH_PROMISE and
  SETTINGS arms refuse `len > upstream_limit || len > max_buffered_frame_len`
  with upstream's own `FrameError::ExcessiveLoad`. The comparison is on the raw
  `u64` varint before any `usize` conversion.
- `frame.rs`: `FrameDecoder` carries `max_buffered_frame_len` (defaulting to
  `FrameDecoder::UNBOUNDED_FRAME_LEN`, i.e. upstream limits only) and decodes
  through `decode_bounded`. A refusal takes upstream's existing
  `FrameProtocolError::ExcessiveLoad` → `H3_EXCESSIVE_LOAD` connection-error
  path, so the patch adds no error variant. `FrameStream::with_max_buffered_frame_len`
  builds a bounded stream, and `FrameStream::split` keeps the ceiling on both halves.
- `DATA` is never bounded: its payload streams to the caller. Unknown frame
  types are not bounded either: upstream skips them without buffering, so a
  ceiling would only turn a harmless extension frame into a connection error.
- `config.rs` / `server/builder.rs` / `client/builder.rs` expose
  `max_buffered_frame_len(value)`. The ceiling is threaded to every decoder
  the connection owns: accepted request streams (`server/connection.rs`),
  CONTROL and PUSH unidirectional streams (`connection.rs`, `stream.rs`), and
  client response streams (`client/connection.rs`).
- Dropped from the 0.0.8 shape: the `ExceedsMaxBufferedLen` /
  `ExceedsMaxBufferedFrameLen` variants (upstream's `ExcessiveLoad` carries the
  same wire outcome), the addressable-length/`saturating_add` guard (upstream's
  fixed limits are far below `usize::MAX`), and the unknown-frame bound.
- Vendored behavioural tests (`--lib frame`, the `ferrum_*` cases) cover:
  - HEADERS and SETTINGS refused before buffering;
  - the boundary at the ceiling and one byte over it;
  - the ceiling never widening upstream's limit;
  - DATA and unknown frames left unbounded;
  - the end-to-end `FrameStream` refusal.

## Files

| File | Purpose |
|---|---|
| `issue.md` | Vulnerability report draft for hyperium/h3. |
| `pr-description.md` | PR description for the API addition and the bound. |
| `h3-max-buffered-frame-len.patch` | Unified diff against stock `h3` 0.0.9 after patches 002–004 (apply the stack in order). |

## Hand-off - how to file upstream

1. Disclosure (done). This directory, including the reproduction in
   `issue.md`, was published with the fix on 2026-08-28, before any private
   report reached the maintainers, so the usual private-first order could not
   be followed. On 2026-11-14 the bug was reported privately to hyperium
   (security advisory report), citing the already-public material. The report's
   identifier is not recorded here while it is under embargo.
   `docs/vendored-patch-lifecycle.json` records it as
   `upstream.filing: reported_privately` with the channel and date.
2. Follow the maintainers' lead on the advisory: if they want a public issue,
   open it in `hyperium/h3` from `issue.md` and record its number here, in the
   lifecycle `upstream.issue_number`, and in the `docs/dependency-policy.md`
   inventory row.
3. Replace the `Fixes #NNN` placeholder in `pr-description.md`.
4. Apply `h3-max-buffered-frame-len.patch` to an h3 checkout and run
   `cargo test -p h3`.
5. Push a fork branch, for example `feat/max-buffered-frame-len`.
6. Open the PR with `pr-description.md`, update this README with the PR number,
   and move the lifecycle entry to `upstream.filing: filed` with its
   `pr_number` (dropping `private_report`).

`issue.md` and `pr-description.md` describe the original 0.0.8 defect and fix.
h3 0.0.9 has since shipped fixed per-type limits, so an upstream proposal now
only needs to make those limits configurable through the builders.

## Retirement

Retirement criteria: `hyperium/h3` ships a release whose receive-side bound
on the declared payload length of buffered HEADERS / PUSH_PROMISE / SETTINGS
frames is configurable through the server (and ideally client) builder, and
which refuses an over-declared frame **before** accumulating its payload toward
the declared length (beyond bytes already returned in a transport chunk).
0.0.9's fixed 1 MiB / 64 KiB limits do not meet this, and neither does a
release that only bounds the decoded field-section size.

Once such a release exists:

1. Bump the workspace `h3` dependency to that release.
2. Keep the vendored h3 crate until patches 002, 003, 004, and 007 are also
   retired (co-retirement group `h3-all`).
3. When all active h3 patches are available upstream, remove the h3
   `[patch.crates-io]` entry (root, `fuzz/Cargo.toml` and
   `tests/performance/mesh/Cargo.toml`), regenerate the three lockfiles, and
   then delete `vendor/h3-0.0.9-ferrum-patched`.
4. Move this directory under
   `docs/upstream-h3-patches/_retired/005-max-buffered-frame-len/` with a
   `STATUS.md` noting the upstream merge and release.
5. **Behaviour that must survive retirement.** Re-point the frontend builder
   calls in `src/http3/server.rs` and the backend frame-ceiling builder calls in
   `src/http3/client.rs` at the upstream setters and keep these tests green:
   - `tests/unit/gateway_core/http3_server_dispatch_tests.rs::h3_listener_builder_binds_frame_bounds_to_the_header_policy`
   - `tests/unit/gateway_core/http3_server_dispatch_tests.rs::h3_backend_client_builder_binds_frame_ceiling_without_response_policy_drift`
   - `tests/unit/gateway_core/http3_server_dispatch_tests.rs::h3_vendored_frame_decoder_refuses_oversized_declared_non_data_length`
   - `tests/unit/gateway_core/http3_server_dispatch_tests.rs::h3_vendored_frame_ceiling_maps_to_excessive_load_on_every_decoder`
   - `tests/unit/gateway_core/http3_server_dispatch_tests.rs::h3_vendored_frame_ceiling_behavioural_regressions_are_present`
   - `tests/unit/gateway_core/http3_server_dispatch_tests.rs::h3_advertised_field_section_size_tracks_configured_header_policy`
   - `tests/unit/gateway_core/http3_server_dispatch_tests.rs::h3_buffered_frame_ceiling_leaves_the_graceful_431_reachable`
   - `tests/unit/gateway_core/http3_server_dispatch_tests.rs::h3_field_section_limits_refuse_an_unrepresentable_header_policy`
   - `tests/unit/gateway_core/http3_server_dispatch_tests.rs::env_config_validation_screens_h3_field_section_limits`

   The three `h3_vendored_*` contracts are vendor-shape assertions and are
   retired with the vendor directory; the rest are Ferrum-owned and must be
   kept. The vendored `--lib frame` behavioural tests
   (the `ferrum_*` cases such as
   `ferrum_max_buffered_frame_len_refuses_declared_headers_before_buffering`, run by the `Vendored Patch Regressions` CI job) are replaced by
   whatever upstream ships; re-verify the equivalent behaviour against the
   registry crate before deleting them.
