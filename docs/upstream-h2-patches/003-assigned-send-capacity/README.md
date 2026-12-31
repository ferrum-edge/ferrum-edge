# h2: report a stream's assigned send window apart from the send buffer

> Governance: tracked in [docs/dependency-policy.md](../../dependency-policy.md).
> Any change to `vendor/h2-0.4.20-ferrum-patched/` must regenerate the drift
> manifest (`scripts/update_vendor_integrity.sh`).

## Status

Deliberate fork — re-affirmed 2026-12-23 by @jeremyjpj0916: h2 main still has only the buffer-capped `capacity()`, and no upstream thread covers the assigned window (the nearest is hyperium/hyper#4228); hyperium accepts only human-written reports, so it stays unfiled until a maintainer writes one.

Governed by the [deliberate fork policy](../../dependency-policy.md#deliberate-fork-policy-and-sla).
Upstream threads:
[hyperium/hyper#4228](https://github.com/hyperium/hyper/issues/4228).
Owner: Ferrum Edge maintainers. Two patches in the same co-retirement group
need it, and it retires only when neither does (see [Retirement](#retirement)).
[Hyper patch 005](../../upstream-hyper-patches/005-h2-small-window-coalescing/README.md)
reads the assigned window.
[Hyper patch 008](../../upstream-hyper-patches/008-h2-response-write-timeout/README.md)
reads it too, because its server response bound counts only a stream with no
window assigned, and also uses the queued-DATA state, the stall-checked reset
and the connection's stalled-send check.

## Problem

`SendStream::capacity()` reports `min(assigned window, max_send_buffer_size)`
minus the bytes already buffered. A caller therefore cannot tell whether a
small value means the peer's flow-control window is short, or only that h2's
per-stream send buffer is full.

Hyper patch 005 needs exactly that distinction. It splits a body chunk at the
assigned capacity so h2 never buffers bytes it would later cut into small DATA
frames as the peer opens its window a few bytes at a time. That is only a risk
when the *window* is short. When the stream already holds window for the whole
chunk and only the send buffer is full, h2 frames the chunk at its maximum
frame size from window it already has. Splitting it there makes the body pipe
wait for the connection to drain the buffer before it can hand over the rest,
once per buffer-full of every large chunk.

Ferrum's backend pool advertises a 1 MiB maximum frame size by default, so a
backend's response body arrives in chunks of up to 1 MiB, against Hyper's
400 KiB default server send buffer on the frontend leg. Before this patch, every such
chunk was split and the frontend response pipe stalled mid-chunk.

## Patch

[`h2-assigned-send-capacity.patch`](h2-assigned-send-capacity.patch) applies
after Ferrum's h2 patch 001, against h2 0.4.20. It adds two read-only accessors
and a lock-atomic conditional reset on `SendStream`, and a stalled-send check on
`server::Connection`:

- `SendStream::capacity_and_assigned()` (`src/share.rs`) returns
  `capacity()` together with the window already assigned to the stream that
  buffered data has not yet claimed, which ignores the send-buffer limit. Both
  come from one acquisition of the streams lock, so the pair is a consistent
  snapshot and a caller that needs both pays one lock, not two. It goes
  through `StreamRef::capacity_and_assigned` (`src/proto/streams/streams.rs`)
  and `Send::capacity_and_assigned` (`src/proto/streams/send.rs`), which
  evaluate the existing `Stream::capacity` with and without the buffer
  limit.
- `SendStream::queued_send_state()` (`src/share.rs`) returns an atomic snapshot
  of `(buffered_send_data, assigned_send_window, in_flight)` from one
  acquisition of the streams lock. Once `h2` moves a DATA frame out of
  `pending_send` into the codec (debiting flow control), `buffered_send_data`
  drops even if the codec chains the frame under transport backpressure;
  `in_flight` (from h2's own `in_flight_data_frame`) says that the codec is
  still writing one.
- `SendStream::reset_if_no_capacity(reason, require_zero_assigned, expected_buffered, before_reset)`
  (`src/share.rs`, `src/proto/streams/streams.rs`) performs the final
  flow-control stall check (including total assigned window covering queued
  DATA, a frame still in the codec and queued-byte progress), runs
  `before_reset` so client timeout signals are published before waking response
  tasks, and issues `send_reset(reason)` under a single acquisition of the
  streams lock, so a concurrent `WINDOW_UPDATE` or partial drain can never lose
  to a write timeout.
- `server::Connection::take_stalled_send_check()` (`src/server.rs`) reports that
  some stream was left with queued DATA that no assigned window covers. The peer
  causes that by lowering `SETTINGS_INITIAL_WINDOW_SIZE`, for which h2 wakes no
  producer (it has an open TODO in `Send::apply_remote_settings`). The peer can
  also do so between a producer reading its capacity and calling `send_data()`,
  so `send_data()` reports it too, on server connections, and wakes the
  connection. `poll_complete` copies the flag out under the lock it already
  holds, so reading it takes none.
- `server::Connection::reset_stalled_sends(now, timeout, reason)` resets every
  stream whose queued DATA has had no assigned window for `timeout`, and returns
  when to call again. The caller supplies the clock. Any window assigned to a
  stream ends its stall. For a stream with a frame still in the codec, the stall
  counts from the end of that frame, which `take_stalled_send_check()` reports.
  `SendStream::exempt_from_stall_resets()` leaves a stream out.

`capacity()`, `reserve_capacity()`, `poll_capacity()`, flow control and
framing are unchanged.

## Regression coverage

`share::ferrum_assigned_capacity_tests` opens a client stream with a 1 KiB send
buffer against a server whose windows cover a 100,000-byte reservation, and
proves that the capped value stops at the 1 KiB buffer while the assigned
value reports the full assignment, and that both drop by the amount buffered
by `send_data` before the connection writes it. It waits for the server to
accept the request and for the assignment to land, bounded by a deadline,
rather than polling a fixed number of times.

`a_tail_whose_window_was_taken_back_is_reset_after_the_bound`,
`window_given_back_ends_the_stall_of_a_tail`,
`data_queued_just_after_its_window_was_taken_back_is_reported` and
`an_exempt_stream_is_never_reset_for_a_stall` cover the stalled-send check on a
finished response whose `SendStream` is gone.

```bash
cargo test --manifest-path vendor/h2-0.4.20-ferrum-patched/Cargo.toml --lib ferrum_assigned_capacity
```

Hyper patch 005's
`a_chunk_within_the_assigned_window_is_not_split_at_the_send_buffer` and
`a_response_chunk_within_the_assigned_window_is_not_split_at_the_send_buffer`
regressions prove the caller's behaviour on the vendored combination, and
Ferrum's
`tests/unit/gateway_core/frontend_h2_response_coalescing_tests.rs::vendored_h2_exposes_the_send_capacity_accessor_hyper_patch_005_reads`
binds the accessor's exact signature, so dropping or changing it breaks the
gateway's test build instead of silently disabling Hyper patch 005's
window-aware path.
`tests/unit/gateway_core/frontend_h2_response_write_stall_tests.rs::vendored_h2_exposes_the_stalled_send_check_hyper_patch_008_runs`
does the same for the stalled-send check.

## Retirement

Co-retire with Hyper patches 005 and 008, or earlier when an h2 release exposes
equivalent assigned-window, flow-controlled queue state, and lock-atomic
stall-reset semantics (or Hyper adopts an equivalent timeout and coalescing
implementation). Then remove this lifecycle entry and patch document and
regenerate `vendor/VENDOR_INTEGRITY.sha256`. Retiring this patch alone is not
a throughput-only change: Hyper patch 008 relies on `queued_send_state()`,
`reset_if_no_capacity()` and the stalled-send check for timeout correctness and
race-free stream resets.
