# hyper: stop re-polling the HTTP/1 write side once the dispatcher is closing

> Governance: tracked in [docs/dependency-policy.md](../../dependency-policy.md).
> Any change to `vendor/hyper-1.10.0-ferrum-patched/` must regenerate the drift
> manifest (`scripts/update_vendor_integrity.sh`).

## Status

Backport of upstream PR [hyperium/hyper#4086](https://github.com/hyperium/hyper/pull/4086)
(fixes [hyperium/hyper#4085](https://github.com/hyperium/hyper/issues/4085); merge
commit `c6cb906fdcbc3df64fc3fb613be57430e0387e48`, shipped in Hyper
[v1.10.1](https://github.com/hyperium/hyper/releases/tag/v1.10.1)).
Owner: Ferrum Edge maintainers.

Release hold reviewed 2026-12-15 by Ferrum Edge maintainers; latest stable 1.13.1; expires 2027-01-14.

## The problem

In Hyper 1.10.0 (`src/proto/h1/dispatch.rs`), `Dispatcher::can_write_again`
returned `true` whenever `body_rx` held a body, and `poll_loop` continued
straight back into its loop whenever the first write poll was ready.

An HTTP/1.1 client connection whose response future is dropped while its
request body is still pending reaches this state:

1. The connection task is writing the request body. The body is pending (the
   client of the gateway stopped sending), so the task is parked.
2. The caller drops the response future. Ferrum's dispatcher does this when
   `backend_read_timeout_ms` fires on a streaming upload that has no
   gateway-owned pump (`backend_write_timeout_ms: 0`, no authorization
   lifetime).
3. Dropping the response future does not wake the task by itself: the poll
   that wrote the request head ran `poll_read` before the head existed, so
   `poll_read_head` never registered the canceled-callback waker. Ferrum wakes
   the task through the waker that last polled the body (its unpumped-upload
   release guard).
4. On that poll `poll_read_head` sees the canceled callback and calls
   `close()`, which sets `is_closing`.
5. `poll_write` now returns `Ready` at once without touching the body, but
   `can_write_again()` is still `true` because `body_rx` is still set, so
   `poll_loop` keeps continuing, runs out of iterations and yields by waking
   itself. It never returns to `poll_inner`, so `is_done()` is never consulted:
   the connection future never finishes and keeps being re-polled.

The connection task therefore never drops the request body. In Ferrum the body
is the client's `Incoming`: hyper's server keeps reading a request body a live
receiver holds, so the client's HTTP/1.1 connection stayed open after the
gateway had already sent its `408`/`504`, and the backend connection stayed
open with it (issue #8062).

## Patch

Apply [the complete ordered stack](../README.md) for reproducible vendor source.

The change backports upstream [hyperium/hyper#4086](https://github.com/hyperium/hyper/pull/4086)
to `src/proto/h1/dispatch.rs`. The unified diff is
[`hyper-h1-closing-dispatcher-releases-body.patch`](hyper-h1-closing-dispatcher-releases-body.patch),
taken against the published Hyper 1.10.0 crate with patches 001 to 011 applied.

- `Dispatcher::can_write_again` is
  `!self.is_closing && self.body_rx.is_some() && self.conn.can_write_body()`.
  A closing dispatcher returns from `poll_loop`, `poll_inner` sees `is_done()`,
  and the connection future completes, dropping the request body.
- The `poll_loop` write re-check no longer skips the second `poll_write` when
  the first was ready. `poll_flush` can be ready with nothing buffered while
  the body is still pending, so the old shortcut could also loop without
  progress (the half-closed-peer case in hyperium/hyper#4085).

The text matches upstream's combined `poll_loop` after both #4086 and #4143
(patch 011), so a rebase onto Hyper >= 1.11.1 carries both unchanged.

Hot path cost: one extra `poll_write` on a write re-check that previously
continued on a ready write, and two field reads in `can_write_again`.

## Regression coverage

- `tests/unit/gateway_core/h1_closing_dispatcher_tests.rs` (in
  `unit_gateway_core_tests`) drives `hyper::client::conn::http1` over an
  in-memory pipe: the request body stays pending, the response future is
  dropped after the peer saw the request head, the task is woken through the
  body's waker, and the connection future must finish and drop the body.
- `tests/functional/scripted_backend_tests.rs`
  (`h1_unpumped_stalled_upload_closes_the_client_connection_after_the_response`)
  checks the whole gateway: after the `408`, both the client connection and
  the backend connection close.

## Retirement

Retire when the vendored Hyper 1.10.0 patch stack (patches 001–011) is rebased
onto Hyper >= 1.10.1 (which ships `hyperium/hyper#4086`), or when the vendored
Hyper crate is retired as a whole.
