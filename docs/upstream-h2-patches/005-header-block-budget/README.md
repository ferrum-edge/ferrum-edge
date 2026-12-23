# h2: bound a header block independently of the frame size

> Governance: tracked in [docs/dependency-policy.md](../../dependency-policy.md).
> Any change to `vendor/h2-0.4.20-ferrum-patched/` must regenerate the drift
> manifest (`scripts/update_vendor_integrity.sh`).

## Status

Deliberate fork with no upstream filing yet, governed by the
[deliberate fork policy](../../dependency-policy.md#deliberate-fork-policy-and-sla).
Owner: Ferrum Edge maintainers.

## Problem

h2 limits a header block by counting its CONTINUATION frames. The count is the
header list limit divided by the receive frame size, plus a quarter, and at
least five. The CONTINUATION that ends the block is not counted. With a frame
size above RFC 9113's 16 KiB minimum this goes wrong in two ways:

- **It bounds frames, not bytes.** At a 32 KiB header limit it admits seven
  frames whatever their size: 112 KiB in 16 KiB frames, 896 KiB in 128 KiB
  frames, 7 MiB in the 1 MiB frames Ferrum's backend pools advertise. An
  unfinished HPACK literal is buffered whole, and header frames are outside
  flow control, so a peer can make the codec hold nearly that much.
- **It refuses what the limit allows.** A peer may keep to 16 KiB frames
  whatever this endpoint advertises. At a 256 KiB header limit and a 128 KiB
  frame size the count is five, so a 200 KiB header block in 16 KiB frames ends
  the connection.

## Patch

[`h2-header-block-budget.patch`](h2-header-block-budget.patch) applies after
Ferrum's h2 patches 001, 003 and 004, against h2 0.4.20. It changes
`src/codec/framed_read.rs` only:

- The CONTINUATION count is always the one for 16 KiB frames.
- One header block may carry at most `(count + 2) × 16 KiB` of frame payload:
  the HEADERS or PUSH_PROMISE frame, every counted CONTINUATION and the last
  one. That is exactly what the count admits at a 16 KiB frame size, so nothing
  accepted there is refused. The check covers a block in a single frame and the
  CONTINUATION that ends a block.
- Both this check and h2's existing "expected CONTINUATION" check also run on
  the head of a frame that is still arriving. A peer therefore cannot leave a
  large frame unfinished that would be refused once complete.

| Header list limit | CONTINUATION count | Bytes for one block |
|---|---|---|
| up to 80 KiB (exclusive) | 5 | 112 KiB |
| 128 KiB | 10 | 192 KiB |
| 256 KiB | 20 | 352 KiB |
| 768,000 bytes (Ferrum's maximum) | 57 | 944 KiB |

The bound is always at least a quarter above the header list limit, and an
encoder that does not make headers longer than their plain form stays within the
limit it was given.

The refusal is `GOAWAY(ENHANCE_YOUR_CALM)` with the debug data
`header_block_too_large`, like the count's `too_many_continuations`. It has to
end the connection: h2 skips the rest of the block, so the HPACK state that all
streams share is no longer in step with the peer's.

The codec is shared with the client side, and the same bound applies to response
headers. Ferrum's backend clients set a header list limit of 16 KiB (direct
HTTP/2 and gRPC pools) or `FERRUM_MAX_HEADER_SIZE_BYTES`. A response over that
limit already fails, and one that decodes to more than four times the limit
already ends the connection. New is that a response between the bound and that
point ends the connection too, instead of failing its own stream only.

## Regression coverage

`codec::framed_read::ferrum_header_block_budget_tests` drives the codec at frame
sizes from 16 KiB to 1 MiB. The existing `budget` filter of the
`Vendored Patch Regressions` job selects it:

```bash
cargo test --manifest-path vendor/h2-0.4.20-ferrum-patched/Cargo.toml --lib budget
```

Ferrum's `tests/unit/gateway_core/frontend_h2_frame_size_tests.rs` checks both
halves on the production listener, and
`tests/unit/gateway_core/h2_client_builder_tests.rs`
(`an_unfinished_response_header_block_is_refused_at_the_bound`) checks the
backend pools' client.

## Retirement

Retire when an h2 release bounds the bytes of a header block independently of
the receive frame size and accepts a block within the header list limit in
16 KiB frames at every frame size. Then remove this lifecycle entry and patch
document and regenerate `vendor/VENDOR_INTEGRITY.sha256`. Retiring it without
such a release means setting the default of `FERRUM_FRONTEND_H2_MAX_FRAME_SIZE`
back to 16 KiB.
