# hyper: reset an upgraded HTTP/2 CONNECT stream with `CONNECT_ERROR`

> Governance: tracked in [docs/dependency-policy.md](../../dependency-policy.md).
> Any change to `vendor/hyper-1.13.1-ferrum-patched/` must regenerate the
> drift manifest (`scripts/update_vendor_integrity.sh`).

## Status

Filed upstream on 2026-09-28: issue
[hyperium/hyper#4209](https://github.com/hyperium/hyper/issues/4209) and PR
[hyperium/hyper#4210](https://github.com/hyperium/hyper/pull/4210), against
hyper `master`. [`issue.md`](issue.md) and
[`pr-description.md`](pr-description.md) keep the texts as filed. Until a
release carries the change, the vendored copy stays a deliberate fork,
governed by the
[deliberate fork policy](../../dependency-policy.md#deliberate-fork-policy-and-sla).
Exit criterion: a hyper release that provides the reset of #4210 (or an
equivalent), the flush barrier and the send-progress API is adopted. #4210
alone is not enough; see [Retirement plan](#retirement-plan). Owner:
Ferrum Edge maintainers. This patch fixes Ferrum issue
[#5781](https://github.com/ferrum-edge/ferrum-edge/issues/5781), a follow-up
to #5765.

### Known difference from the upstream PR

hyperium/hyper#4210 ports only the reset of this patch onto hyper `master`,
with extra tests. It has neither the flush barrier nor `send_progress()` (see
[Patch](#patch)). The reset itself differs in one detail: when
`UpgradedSendStreamTask` ends with an error, the upstream version clears the
reset receiver before it sends that error to `H2Upgraded`. In the vendored
copy the receiver lives until the finished task is dropped, so a
`reset_with_connect_error` call that races the task's end (for example, right
after a write returned the peer's reset) can return `true` although no
`RST_STREAM` will be sent. The wire result is the same either way: the stream
has already ended. Edge does not need the change for correctness: its two
callers, `end_hbone_connect_stream` in `src/proxy/hbone_proxy.rs` and
`TunnelIo::drop` in `src/proxy/service_waypoint_l7_proxy.rs`, use the return
value only to decide whether to log a debug line, then drop the stream. The
vendored copy is left as is, so the ports to 1.10.0 and 1.13.1 retain that
local behavior. Adopting the upstream form remains a separate reviewed
behavior change at retirement.

## The problem

An HBONE tunnel is an HTTP/2 `CONNECT` stream. The destination gateway gets
it from hyper as `hyper::upgrade::Upgraded` and relays it to a TCP backend
(the byte-stream relay) or a local UDP socket (the datagram relay). When the
relay ends, the gateway drops the `Upgraded`, or the byte-stream copy shuts
it down after the backend's FIN.

In published hyper (`src/proto/h2/upgrade.rs`, checked in 1.10.0 and 1.13.1),
both paths end the stream with a clean `END_STREAM`:

- `H2Upgraded` holds only an mpsc sender. The `h2::SendStream` belongs to a
  spawned `UpgradedSendStreamTask`.
- `poll_shutdown` and drop both close that channel, and the task answers a
  closed channel with `send_data(SendBuf::None, true)`.
- `H2Upgraded` is `pub(super)` inside the private `mod proto`, so
  `Upgraded::downcast` cannot reach it, and no public API resets the stream.

A relay that ended because the backend reset the connection, or because the
datagram relay's socket failed, therefore looked the same on the wire as a
normal close. For the byte-stream relay that reads as a complete response.
RFC 9113 section 8.5 has a proxy treat any error in the tunnelled TCP
connection as a stream error of type `CONNECT_ERROR`. #5765 recorded the
cause in the gateway's transaction log, but the client could not see it.

## Patch

The base is the crates.io `hyper` 1.13.1 source (package checksum
`0b4103e2402359816f712c8d94e2258d6a1af36030e67bdec27448b22526eb0c`, upstream
commit `16ac4b5f42b0933d95ae9782c635d5d4c7173afc`). Four files under
`src/` differ: `common/io/rewind.rs`, `proto/h2/mod.rs`, `proto/h2/upgrade.rs`
and `upgrade.rs`. The unified diff is
[`hyper-upgraded-h2-connect-error-reset.patch`](hyper-upgraded-h2-connect-error-reset.patch).
It is patch 001 of [the complete ordered stack](../README.md), based on the
published Hyper 1.13.1 crate archive.
The crate's `Cargo.lock`, `Cargo.toml.orig` and `.cargo_vcs_info.json` are not
vendored.

- **`Upgraded::reset_with_connect_error(&mut self) -> bool`** (new public
  method, `src/upgrade.rs`, gated on `http2` plus `client` or `server`). For
  an HTTP/2 upgrade it queues `RST_STREAM(CONNECT_ERROR)` in place of the
  `END_STREAM` and returns `true`. It returns `false` and does nothing for an
  HTTP/1 upgrade, for a second call, or once the stream's send side has
  finished (after a completed shutdown, or after the send task saw a peer
  reset). It reaches the inner `H2Upgraded` with a `&mut` form of the existing
  `TypeId` downcast (`__hyper_downcast_mut`, modeled on
  `std::error::Error::downcast_mut`), through `Rewind::get_mut`, which was
  already written but commented out.
- **`src/proto/h2/upgrade.rs`**: `H2Upgraded` becomes `pub(crate)`. A second
  oneshot channel carries the reset reason from `H2Upgraded` to
  `UpgradedSendStreamTask`. The task polls it while a write or a flush is
  pending, and again right after it polls the data channel. So a reset queued
  just before a drop still wins over the `END_STREAM` a closed channel would
  send, and the task calls `SendStream::send_reset(reason)` and ends. A dropped
  sender (no reset) clears the receiver, and the task then behaves as before.
- **Flush barrier** (`src/proto/h2/upgrade.rs`, plus the buffer type in
  `src/proto/h2/mod.rs`). In published hyper, `poll_flush` on an upgraded
  HTTP/2 stream completes as soon as the channel to the send task has room.
  Here a flush after a write queues a `SendItem::Flush` behind the data and
  completes only when the task acknowledges it. The task does that once h2 has
  moved every byte it was given past flow control, which `TrackedCursor`
  counts. The flush fails if h2 discarded any of those bytes, or if the task
  ended without acknowledging it.
- **`Upgraded::send_progress(&mut self) -> Option<H2SendProgress>`** (new
  public method and type, exported from `src/upgrade.rs` under the same
  gates). `H2SendProgress::snapshot()` returns how many bytes h2 has moved past
  flow control and when it last did so. The method returns `None` for an
  upgrade that is not HTTP/2.

hyper 1.11.0 made writes wait for h2 capacity too
([hyperium/hyper#4102](https://github.com/hyperium/hyper/pull/4102)): the send
task keeps a write it cannot hand over in a `buffered` field and stops reading
the channel. This patch's task already did that for its flush barrier, so the
port drops upstream's field and keeps the patch's `pending_chunk` and
`pending_flush`. Between them they hold at most one item, data or barrier, in
channel order.

A reset discards data that was written but not yet handed to h2; RST_STREAM
discards it on the wire anyway.

Hot path cost of the reset: at most one extra poll of a
`futures_channel::oneshot::Receiver` per pass of the send task's loop (an atomic
check), and one more allocation per upgrade for the oneshot. It changes nothing
for a stream that is never reset. The barrier and the progress counter add one
shared allocation per upgrade and a oneshot for each flush that follows a write.
Handing a piece of data to h2 costs a few atomic updates. h2 then advances it in
one or more steps, each with a clock read and three atomic updates. A mutex is
locked whenever the data queued in h2 drains, even with no flush waiting, and
when a waiting flush registers its waker.

## Ferrum call sites

`src/proxy/hbone_proxy.rs` lends the `TokioIo<Upgraded>` to the relay instead
of moving it in, then ends the stream in `end_hbone_connect_stream`:

- **Byte-stream relay** (`bidirectional_copy_for_fenced_relay`): resets when
  the relay recorded any first failure other than the idle window: a socket
  error, a backend read/write deadline (#5858), the half-close cap (#5858), or
  a fence revocation (#5858). `hbone_relay_failure_resets_stream` decides.
- **Datagram relay** (`relay_hbone_udp`): resets for every ending except
  `tunnel_closed` and `idle_timeout`: the four socket-error endings
  (`tunnel_read_error`, `tunnel_write_error`, `app_send_error`,
  `app_recv_error`), plus `tunnel_write_stalled` and `revoked` (#5858).
  `HboneUdpRelayEnd::resets_stream` decides. The relay's `from_app` pump no
  longer half-closes the tunnel on its way out: every one of its endings is
  an error, and a half-close would queue `END_STREAM` ahead of the reset.
- **Datagram relay through a NodeWaypoint** (`relay_hbone_udp_via_node_waypoint`,
  #8087): the same rule over a second tunnel instead of a socket. It also keeps
  the clean end for `node_waypoint_closed`, and resets for
  `node_waypoint_read_error`, `node_waypoint_write_error` and
  `node_waypoint_write_stalled`.

Every other ending (a peer close, an idle expiry) drops the stream and keeps
the clean `END_STREAM` it had before.
A failure after the byte-stream relay has already half-closed the stream
toward the client (the backend sent FIN first) cannot be signalled: the send
side has finished, so `reset_with_connect_error` returns `false`.

ServiceWaypoint L7 termination (`src/proxy/service_waypoint_l7_proxy.rs`) uses
all three capabilities. `TunnelIo` sends a requested reset when it is dropped,
and uses the flush barrier and `send_progress()` to know when h2 has framed its
output.
`ClientWriteStallIo` (`src/proxy/client_write_stall.rs`) uses `send_progress()`
to refresh the client write-stall deadline on partial progress.

## Regression coverage

In the vendored crate:

- `proto::h2::upgrade::ferrum_connect_error_reset_tests`. Every test but the
  last runs a real h2 client and server over an in-memory pipe, with the
  server side wrapped in hyper's `Upgraded` and its send task spawned:
  - `reset_sends_rst_stream_connect_error`: a reset followed at once by a drop
    reaches the client as `RST_STREAM(CONNECT_ERROR)`, and a second reset
    returns `false`.
  - `reset_after_data_sends_rst_stream_connect_error`: a reset after data
    reached the client.
  - `drop_without_reset_ends_the_stream_cleanly`: a plain drop still sends
    `END_STREAM`.
  - `reset_after_completed_shutdown_does_nothing`: after a completed shutdown
    the reset returns `false` and the client sees `END_STREAM`.
  - `reset_ignores_non_h2_upgrades`: a non-HTTP/2 upgrade is left alone and
    still downcasts.
  - `flush_waits_until_h2_advances_buffered_bytes_and_updates_progress`:
    `poll_flush` waits for `TrackedCursor` bytes to clear `h2` flow control and
    advances `Upgraded::send_progress()`.
  - `flush_fails_when_peer_reset_discards_buffered_bytes`: a peer `RST_STREAM`
    that discards buffered `TrackedCursor` bytes fails `poll_flush`.
  - `flush_fails_after_local_reset_drops_queued_bytes`: a local reset that
    cancels an unacknowledged flush returns an error rather than `Ok(())`.

The `Vendored Patch Regressions` CI job runs them with

```bash
cargo test --manifest-path vendor/hyper-1.13.1-ferrum-patched/Cargo.toml --features full --lib ferrum_connect_error_reset
```

End to end, `tests/integration/mesh_hbone_tests.rs` drives real HBONE
CONNECTs through the gateway with a raw h2 client:

- `hbone_relay_backend_reset_sends_rst_stream_connect_error` and
  `hbone_relay_backend_close_still_ends_stream_cleanly` (byte-stream relay,
  backend RST vs. FIN).
- `egress_udp_relay_socket_error_sends_rst_stream_connect_error` and
  `egress_udp_relay_tunnel_close_still_ends_stream_cleanly` (datagram relay,
  refused destination socket vs. client close).

## Retirement plan

Retire only when an upstream hyper release provides ALL THREE capabilities that
Ferrum Edge depends on from this patch:

1. Resetting an upgraded HTTP/2 `CONNECT` stream with a chosen error code
   (`reset_with_connect_error`, as in hyperium/hyper#4210, whose text is in
   [`pr-description.md`](pr-description.md), or an equivalent), used by both
   `end_hbone_connect_stream` in `src/proxy/hbone_proxy.rs` and
   `TunnelIo::drop` in `src/proxy/service_waypoint_l7_proxy.rs`.
2. A flow-control-aware `poll_flush` barrier on upgraded HTTP/2 streams
   (`SendItem::Flush` + `TrackedCursor`) that waits until queued bytes advance
   past `h2` flow control and fails if bytes are discarded or canceled before
   acknowledgment, required by ServiceWaypoint L7 termination
   (`src/proxy/service_waypoint_l7_proxy.rs`) so `TunnelIo::poll_flush` and
   `ClientWriteStallIo` never clear pending output or release tunnel permits
   early.
3. Monotonic outbound byte-progress tracking (`Upgraded::send_progress()` /
   `H2SendProgress::snapshot()`) updated when `h2` advances queued bytes past
   flow control, required by `ClientWriteStallIo::new_with_progress`
   (`src/proxy/client_write_stall.rs`) to refresh write-stall deadlines on
   partial progress without extending them past the configured timeout.

The vendored hyper copy also carries patches 002–009 and 014 (see
[`../series`](../series)), and production code uses Ferrum-only APIs from them
(for example patch 004's `hyper::ext::Http2BodyWriteTimeout`). So:

- **While any of those patches is still needed:** migrate
  `src/proxy/hbone_proxy.rs`, `src/proxy/service_waypoint_l7_proxy.rs`, and
  `src/proxy/client_write_stall.rs` to the upstream reset, flush-barrier, and
  send-progress APIs, drop only this patch's hunks from
  `vendor/hyper-1.13.1-ferrum-patched/`, remove it from `series`, and
  regenerate the remaining patch stack and the drift manifest. Keep the
  `[patch.crates-io]` entries and the vendor copy.
- **Only when every hyper patch has an adopted upstream replacement:**

1. Migrate `src/proxy/hbone_proxy.rs`, `src/proxy/service_waypoint_l7_proxy.rs`,
   and `src/proxy/client_write_stall.rs` to the upstream APIs.
2. Remove the `hyper` line from `[patch.crates-io]` in `Cargo.toml`,
   `fuzz/Cargo.toml` and `tests/performance/mesh/Cargo.toml`.
3. Restore the registry `source`/`checksum` lines in `Cargo.lock`,
   `fuzz/Cargo.lock` and `tests/performance/mesh/Cargo.lock` with a normal
   lockfile update, then `git rm -r vendor/hyper-1.13.1-ferrum-patched/`.
4. Remove the inventory row and the lifecycle entry, drop the CI step, and
   regenerate `vendor/VENDOR_INTEGRITY.sha256`.
