# hyper: keep reading an HTTP/1 transport past one TLS record while more is ready

> Governance: tracked in [docs/dependency-policy.md](../../dependency-policy.md).
> Any change to `vendor/hyper-1.13.1-ferrum-patched/` must regenerate the
> drift manifest (`scripts/update_vendor_integrity.sh`).

## Status

Deliberate fork — re-affirmed 2026-12-23 by @jeremyjpj0916: tokio-rustls 0.26.5 and later return more than one record per read (rustls/tokio-rustls#198) and Ferrum locks 0.26.6, so this patch is superseded one layer down; it stays until hosted runs confirm its removal.

Governed by the [deliberate fork policy](../../dependency-policy.md#deliberate-fork-policy-and-sla).
Upstream threads:
[rustls/tokio-rustls#198](https://github.com/rustls/tokio-rustls/pull/198) and
[rustls/tokio-rustls#204](https://github.com/rustls/tokio-rustls/issues/204).
Owner: Ferrum Edge maintainers. Part of Ferrum issue
[#5588](https://github.com/ferrum-edge/ferrum-edge/issues/5588). The behaviour
it works around comes from the transport rather than from hyper itself (see
below), and tokio-rustls 0.26.5 changed it there.

## The problem

hyper's HTTP/1 `Buffered::poll_read_from_io` issues exactly one `poll_read` per
call. Over a plain socket that one read returns everything the kernel holds,
up to the buffer size. Over tokio-rustls before 0.26.5 it does not:
`TlsStream::poll_read` returns as soon as any plaintext is available, which is
one decrypted TLS record (at most 16 KiB), even when the socket already holds
many more.

So a bulk HTTP/1 body over TLS crosses hyper 16 KiB at a time. On Ferrum's
reqwest backend leg every record became its own body chunk: a decode, a
`Bytes` through the body channel, a cross-task wakeup, a frontend write and a
TLS record on the client side. Measured on Linux in the benchmark topology
(HTTPS client → gateway → HTTPS backend, 100 workers, 1 MiB echo), Ferrum
spent 2.03 ms of CPU per request against Envoy 1.39.1's 1.61 ms; AES-GCM,
kernel copies and `memcpy` were comparable, and the difference was spread thinly
across that per-chunk path.

## Patch

Apply [the complete ordered stack](../README.md) for reproducible vendor source.

The read-ahead lives in `src/proto/h1/io.rs`; the upgrade handoff below also
touches `src/common/io/rewind.rs`, `src/upgrade.rs`, `src/proto/h1/conn.rs`,
`src/proto/h1/dispatch.rs`, and the HTTP/1 client and server connections
(`src/client/conn/http1.rs`, `src/server/conn/http1.rs`). The unified diff is
[`hyper-greedy-h1-read.patch`](hyper-greedy-h1-read.patch), taken against
the published hyper 1.13.1 crate with patches 001 and 002 applied (001 also touches `rewind.rs`
and `upgrade.rs`).

Since hyper 1.11.0
([hyperium/hyper#4093](https://github.com/hyperium/hyper/pull/4093)) a read asks
for no more room than `max_buf_size` leaves. The port keeps that cap: this patch
only reads again into room the buffer already has.

After a successful read, if that read returned at least `GREEDY_READ_MIN`
(16 KiB, one maximum TLS record's plaintext) and the read buffer has room,
`poll_read_from_io` reads again into the same buffer, up to
`GREEDY_READ_MAX_ROUNDS` (16) extra reads. It stops at the first read that is
short, returns `Pending`, or fails, and hands over everything read so far. A
`Pending` has already registered the waker. A read error is retained and
delivered after the bytes already buffered, because the `Read` contract does
not guarantee that a transport error will recur on the next read. (Over
plain TCP a reset is reported once and later reads see EOF, which would end a
close-delimited body as if the peer had closed it.)

- A read shorter than 16 KiB never triggers another, so small messages (a
  10 KiB request) cost no extra `recv`.
- Filling the buffer lets hyper's adaptive read strategy grow as it was
  designed to, so bulk bodies settle into 64–128 KiB reads.
- It applies to every HTTP/1 connection hyper drives: Ferrum's frontend
  listeners and its reqwest backend pools.

### Upgrades

An upgrade (101 Switching Protocols, WebSocket, or CONNECT) carries a
pending error into the tunnel ([#5911](https://github.com/ferrum-edge/ferrum-edge/issues/5911)).
`Buffered::into_inner` returns it next to the IO and the buffered bytes, and
the HTTP/1 client and server `UpgradeableConnection`s build the `Upgraded`
with it. `Upgraded` keeps the buffered bytes in `Rewind`, which now also holds
the error: its first read after the buffered bytes returns the error once,
before it reads the IO again. Without this, a reset seen during read-ahead was
lost and the tunnel's next read over plain TCP returned EOF, so a WebSocket or
TCP relay closed normally instead of recording an abortive close. The upgrade
API does not change.

Two paths still drop a pending error, with a `debug!` log, because their
return types have no place for it: `Connection::into_parts` on the HTTP/1
client and server (used with `without_shutdown` for manual upgrades), and a
successful `Upgraded::downcast`. A failed downcast keeps the error on the
`Upgraded` it returns. Ferrum never uses `Connection::into_parts`; its HTTP/1
WebSocket relay-shard handoff calls `hyper_util::server::conn::auto::upgrade::downcast`
only after `H1FramingSignals::saw_read_error()` confirms that no read error
occurred during HTTP/1 read-ahead, and otherwise declines the downcast so the
tunnel reads `Upgraded` directly with its pending error intact.

## Measured

Same Linux host, same image apart from this patch, HTTPS/1.1 echo, two
interleaved rounds each:

| payload | rps before → after | CPU µs per request | syscalls per request |
|---|---|---|---|
| 10 KiB | 56,297 / 57,331 → 57,497 / 57,793 | 65 → 64 | 8.2 → 8.2 |
| 70 KiB | 15,820 / 15,711 → 17,573 / 17,512 (+11%) | 208 → 180 | 28 → 23 |
| 1 MiB | 1,475 / 1,436 → 1,686 / 1,679 (+15%) | 2,033 → 1,645 | 269 → 190 |

## Regression coverage

`proto::h1::io::tests::ferrum_greedy_read_after_full_records` hands `Buffered`
two full 16 KiB reads and a short one in a single `poll_read_from_io` (and
fails with 16,384 bytes without the patch);
`ferrum_greedy_read_skips_short_reads` proves a short first read returns alone;
`ferrum_greedy_read_preserves_read_ahead_error` proves a one-shot error
during read-ahead is delivered once, after every buffered byte has drained
through small reads; `ferrum_greedy_read_error_fails_a_close_delimited_body`
proves a close-delimited body cut by that error fails instead of ending cleanly;
`ferrum_greedy_read_error_reaches_the_upgraded_tunnel` upgrades a client
connection with a 101 whose read-ahead ends in a one-time `ConnectionReset`,
and proves the tunnel reads every buffered byte, then the reset, then EOF; and
`ferrum_greedy_read_error_reaches_a_server_upgraded_tunnel` proves the same on
the server, for a client that sends 16 KiB of tunnel bytes right behind its
upgrade request and then resets
([#5920](https://github.com/ferrum-edge/ferrum-edge/issues/5920)). Both
upgrade tests also assert that the scripted reset was read by the connection
before the upgrade, so neither can pass without exercising the read-ahead. The
client test builds with hyper's `http1,http2,client` features and the server
test with `http1,http2,server`; `http2` is needed because the upstream test
module imports `Compat`, which hyper builds only with `http2`.
The `Vendored Patch Regressions` CI job runs them with

```bash
cargo test --manifest-path vendor/hyper-1.13.1-ferrum-patched/Cargo.toml --features full --lib ferrum_greedy_read
```

## Retirement plan

tokio-rustls 0.26.5 and later fill the caller's buffer from every record already
readable. 0.26.5 drops an error that it meets on the way, so that an interrupted
body looks complete
([rustls/tokio-rustls#204](https://github.com/rustls/tokio-rustls/issues/204));
0.26.6 returns it with the next read, as this patch does. So 0.26.6 is the oldest
version that can replace this patch. Retire once hosted functional
and benchmark runs pass without this patch, or when the vendored hyper is
retired as a whole. Drop the patch's hunks (the read-ahead and the upgrade
handoff go together) from the vendored copy, the inventory row, the lifecycle
entry and the CI command, then regenerate `vendor/VENDOR_INTEGRITY.sha256`.
