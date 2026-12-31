# h2: read medium DATA frames into a larger buffer

> Governance: tracked in [docs/dependency-policy.md](../../dependency-policy.md).
> Any change to `vendor/h2-0.4.20-ferrum-patched/` must regenerate the drift
> manifest (`scripts/update_vendor_integrity.sh`).

## Status

Owner: Ferrum Edge maintainers.

Upstream already tracks the problem:

- **[hyperium/h2#902](https://github.com/hyperium/h2/issues/902)** (issue): "Sending and receiving data frames introduces significant overhead".
- **[hyperium/h2#904](https://github.com/hyperium/h2/pull/904)** (PR): "feat: add recv buffer size option with improved recv buffer capacity recovery".

Both were opened by a third party on 2026-05-05 and 2026-05-06, and the PR is
open. The weekly lifecycle poll watches #904.

#904 makes the read buffer's size a setting and keeps a second buffer, so that
the size does not shrink while DATA is still referenced. We carry a smaller
change instead, because:

- its default stays 8 KiB, and hyper has no setting to pass another size through;
- one size for every connection does not fit: 32 KiB everywhere made full-size
  frames slower (see below);
- it keeps up to two buffers for each connection, also while it is idle.

Do not file a separate upstream issue or PR.

## The problem

`tokio_util`'s `FramedRead` reads into a buffer of 8 KiB. Each frame is split
off that buffer without a copy, so while the frame is still referenced its
memory cannot be used again. When the next frame does not fit in what is left,
the length-delimited codec allocates a new buffer: 8 KiB again, or exactly the
frame if that is larger.

A DATA frame between 8 and 16 KiB never fits such a buffer. On a connection with
many streams, each of these frames costs its own read, its own allocation, and a
copy of the part that was already read.

A DATA frame of 16 KiB, the default maximum, also gets its own buffer, but a
larger one does not help it: two of them hardly fit, and more of the next one is
copied.

## Patch

[`h2-sized-read-buffer.patch`](h2-sized-read-buffer.patch) applies after
Ferrum's h2 patches 001, 003 and 004, against h2 0.4.20. The change is in
`src/codec/framed_read.rs`, plus a hook for idle connections in
`src/proto/connection.rs` (with its `Codec` delegates in `src/codec/mod.rs`) and
test-only accessors in `src/client.rs` and `src/server.rs`.

- **When a connection reads into 32 KiB buffers.** The last DATA frame that did
  not fit in 8 KiB decides, with its 9-byte header included: below 16,384 bytes
  it turns large buffers on, from there on it turns them off. Smaller frames and
  other frame types change nothing.
- **When the buffer changes.** Only when the frame it starts with does not fit
  in what is left of it, which is when the codec would allocate too. The part of
  the frame that was already read is copied, as before. Going back takes a new
  8 KiB buffer, because `BytesMut` allocates its replacements with the capacity
  of the first one.
- **Idle connections.** When there is nothing to read, a large buffer that holds
  no bytes is freed if the connection has no open stream, and the next read
  allocates one of the right size. Connections that never received a medium frame
  keep their 8 KiB as before.
- **Quiet connections with open streams** keep the large buffer, up to 24 KiB
  more than before. Freeing it on every poll that finds nothing to read cost
  about a third of the gain, because a busy connection often has nothing to read
  for a moment.
- **Limits.** A frame longer than 32 KiB is left to the codec, which allocates
  for it or refuses it with `FRAME_SIZE_ERROR`.

Frame decoding, flow control and the order of frames are unchanged.

The cost is memory while a body is read slowly: a DATA payload that is still
referenced keeps the whole buffer it was read into. A single small frame can so
hold 32 KiB instead of 8 KiB, on a connection whose peer also sends medium
frames.

## Measured effect

Run side by side in an arm64 Linux VM (200 streams, TLS on both legs, mean
change ± standard error), the patched gateway against `main`:

| Payload | Throughput | Gateway CPU per request |
|---|---|---|
| HTTP/2, 10 KiB | +0.9% ±0.2 | -1.6% ±0.2 |
| gRPC, 10 KiB | +1.8% ±0.3 | -3.1% ±0.3 |
| HTTP/2, 1 KiB | -0.5% ±0.2 | +0.5% ±0.3 |
| HTTP/2, 70 KiB | -0.1% ±0.5 | +0.8% ±0.3 |
| HTTP/2, 1 MiB | -0.1% ±0.4 | +0.3% ±0.3 |
| gRPC, 70 KiB | +0.3% ±0.6 | 0.0% ±0.6 |

With the large buffer turned on and off in one binary, which leaves out
differences between two builds, HTTP/2 at 10 KiB gained 1.9% ±0.3 in throughput
and 3.0% ±0.2 in CPU per request.

In a prototype, a 32 KiB buffer for every connection cost 1.0% at 70 KiB and 2.2%
at 1 MiB, so the size follows the frames.

## Regression tests

The regression tests are `codec::framed_read::ferrum_sized_read_buffer_tests` in
the vendored crate. CI runs them in the `Vendored Patch Regressions` job. Run
them with:

```bash
cargo test --manifest-path vendor/h2-0.4.20-ferrum-patched/Cargo.toml --lib ferrum_sized_read_buffer
```

They check that:

- Medium frames share reads.
- Full-size frames, also with small ones in between, keep the stock buffer, and
  switch a connection back to it.
- A client and a server connection hold no large buffer once their last stream
  has ended, keep it while one is open, and get one again for the next request.
- A server connection frees the buffer after its last stream also while its own
  writes are blocked.
- Freeing the buffer never drops bytes that were read, and the next read gets a
  large buffer, not a tiny one.
- A connection that waits in the middle of a frame, at any offset around its
  header, keeps what it has read.
- Payloads of many sizes survive every change of buffer, also when a read
  returns 1 byte at a time, while all earlier payloads are still referenced.
- Only DATA frames choose the buffer.
- A frame over the maximum size is still refused.

## Retirement

Retire this patch when an h2 release that reads several medium DATA frames at a
time is adopted: hyperium/h2#904 with a buffer size that hyper lets Ferrum set,
or an equivalent. The merge of #904 alone does not retire it, because its
default stays 8 KiB. Measure the protocol benchmark at 10 KiB, 70 KiB and 1 MiB
first. Then remove this lifecycle entry and patch document and regenerate
`vendor/VENDOR_INTEGRITY.sha256`.
