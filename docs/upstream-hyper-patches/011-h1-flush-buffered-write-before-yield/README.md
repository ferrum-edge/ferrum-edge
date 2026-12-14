# hyper: flush HTTP/1 bytes buffered by the write re-check before yielding

> Governance: tracked in [docs/dependency-policy.md](../../dependency-policy.md).
> Any change to `vendor/hyper-1.10.0-ferrum-patched/` must regenerate the drift
> manifest (`scripts/update_vendor_integrity.sh`).

## Status

Backport of upstream PR [hyperium/hyper#4143](https://github.com/hyperium/hyper/pull/4143)
(merge commit `f660f5bf6eed3fe793f899507ff5bb9e266d4b0d`, shipped in Hyper
[v1.11.1](https://github.com/hyperium/hyper/releases/tag/v1.11.1)).
Owner: Ferrum Edge maintainers.

Release hold reviewed 2026-12-13 by Ferrum Edge maintainers; latest stable 1.13.1; expires 2027-01-12.

## The problem

In Hyper 1.10.0 (`src/proto/h1/dispatch.rs`, `Dispatcher::poll_loop`), the main
loop polls `poll_read`, `poll_write`, and `poll_flush`, then enters a
`!wants_read_again && wants_write_again` write re-check that calls
`self.poll_write(cx)` a second time and returns `Poll::Ready(Ok(()))` straight
out of `poll_loop` when that second `poll_write` returns `Poll::Pending` —
without calling `poll_flush`.

`poll_write` loops until either the body pends or the message ends and returns
`Poll::Pending` even after buffering frames into `self.conn.io.write_buf`. When
a streaming request body (such as Ferrum's `UploadPumpSource`, backed by
`tokio::sync::mpsc::Receiver`) delivers its final chunk between the two
`poll_write` calls:

1. `poll_write` #1 sees an empty channel, registers the connection task's waker
   in `rx_waker`, and returns `Poll::Pending`.
2. `poll_flush` #1 flushes headers (and any earlier chunks) to the backend
   socket and returns `Poll::Ready(Ok(()))`, setting `wants_write_again = true`.
3. Concurrently on another core, the upload pump pushes the final frame into the
   channel (`Chan::send` -> `tx.push`) and has not yet executed
   `rx_waker.wake()`.
4. `poll_write` #2 pops the final frame (`is_end_stream() == true`), buffers it
   via `write_body_and_end()` into `write_buf`, drops `self.body_rx` (which
   drops `tokio::sync::mpsc::Receiver`, calling `rx_waker.take_waker()` and
   clearing the waker without waking it), and returns `Poll::Pending`.
5. `poll_loop` yields without calling `poll_flush`. When the pump executes
   `rx_waker.wake()`, the slot is already `None`, so the wake is a no-op.

The final bytes stay stranded in `write_buf`, the backend blocks waiting for the
remainder of `Content-Length` (or chunked `0\r\n\r\n`), and the request stalls
until `backend_read_timeout_ms` fires and Edge returns `504` (#7614). The same
defect strands chunked `0\r\n\r\n` terminators and server-side streaming
response endings buffered during the write re-check.

## Patch

Apply [the complete ordered stack](../README.md) for reproducible vendor source.

The change backports upstream [hyperium/hyper#4143](https://github.com/hyperium/hyper/pull/4143)
across `src/proto/h1/io.rs`, `src/proto/h1/conn.rs`, and
`src/proto/h1/dispatch.rs`. The unified diff is
[`hyper-h1-flush-buffered-write-before-yield.patch`](hyper-h1-flush-buffered-write-before-yield.patch),
taken against the published Hyper 1.10.0 crate with patches 001 to 010 applied.

- `Buffered::has_buffered_write(&self) -> bool` (`src/proto/h1/io.rs`) reports
  whether `self.write_buf.remaining() > 0`.
- `Conn::has_buffered_write(&self) -> bool` (`src/proto/h1/conn.rs`) forwards to
  `self.io.has_buffered_write()`.
- `Dispatcher::poll_loop` (`src/proto/h1/dispatch.rs`) calls
  `let _ = self.poll_flush(cx)?;` before returning `Poll::Ready(Ok(()))` from
  the write re-check whenever `self.conn.has_buffered_write()` is true.

Hot path cost: zero when the write re-check buffered nothing (two integer
additions checking `write_buf.remaining() > 0`). When the re-check did buffer
bytes, it performs the flush required to avoid stranding them.

## Regression coverage

- `tests/unit/gateway_core/h1_write_recheck_flush_tests.rs` (in
  `unit_gateway_core_tests`):
  - `h1_client_post_flushes_final_content_length_chunk_buffered_by_write_recheck`
    drives a reused keep-alive HTTP/1.1 client connection through a multi-chunk
    `Content-Length` POST whose final chunk arrives on the write re-check poll
    without waking the task.
  - `h1_client_single_chunk_post_flushes_body_buffered_by_write_recheck` covers
    a single-chunk `Content-Length` POST where headers flush first and the sole
    body chunk arrives on the write re-check poll.
  - `h1_client_post_flushes_chunked_eof_buffered_by_write_recheck` covers a
    chunked POST whose terminating `0\r\n\r\n` is buffered during the write
    re-check.
  - `h1_server_flushes_chunked_eof_buffered_by_write_recheck` covers the server
    side of the same `Dispatcher::poll_loop` re-check.
  - `h1_client_manual_single_poll_flushes_write_recheck_without_extra_wake`
    manually polls `hyper::client::conn::http1::Connection` once and asserts
    that every byte of the final chunk is already flushed to the peer on the
    first `Poll::Pending`, without any follow-up wakeup.

## Retirement

Retire when the vendored Hyper 1.10.0 patch stack (patches 001–010) is rebased
onto Hyper >= 1.11.1 (which ships `hyperium/hyper#4143`), or when the vendored
Hyper crate is retired as a whole.
