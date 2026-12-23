# hyper: preserve HTTP/2 body progress at every positive window

> Governance: tracked in [docs/dependency-policy.md](../../dependency-policy.md).
> Any change to `vendor/hyper-1.13.1-ferrum-patched/` must regenerate the
> drift manifest (`scripts/update_vendor_integrity.sh`).

## Status

The original workaround was filed on 2026-09-30 as
[hyperium/hyper#4211](https://github.com/hyperium/hyper/issues/4211) and
[hyperium/hyper#4212](https://github.com/hyperium/hyper/pull/4212). Its fixed
1 KiB send-capacity threshold was unsafe for smaller legal peer windows.
The PR was revised to test positive-capacity progress, then **closed unmerged
on 2026-10-04 at 08:45:54 UTC**. It did not deliver an upstream implementation
for adoption, and a release containing that PR is not a retirement trigger.

The current pending-body implementation is a **deliberate fork**, governed by
the [deliberate fork policy](../../dependency-policy.md#deliberate-fork-policy-and-sla).
It is required by [Hyper patch 004](../004-h2-body-write-timeout/README.md).
Owner: Ferrum Edge maintainers; dependency-governance owner:
`@jeremyjpj0916`. The closed proposal is historical context, not upstream
acceptance of the current fork.

Deliberate fork — re-affirmed 2026-12-23 by @jeremyjpj0916: hyper already sends at every positive window, so there is nothing to file (hyperium/hyper#4211 and hyperium/hyper#4212 are closed); this patch stays as the pending-chunk base of patches 004, 005 and 008.

[`issue.md`](issue.md) and [`pr-description.md`](pr-description.md) archive the
upstream issue and final PR description. This work originated in Ferrum issue
[#5588](https://github.com/ferrum-edge/ferrum-edge/issues/5588).

## What was true

Hyper can hand h2 a buffered request-body chunk while only a small amount of
connection capacity is assigned. h2 then emits a DATA frame no larger than that
capacity. A long run of frames under 256 bytes is charged against h2's
connection-level DATA-frame budget; exhausting the budget closes the connection
with `GOAWAY(ENHANCE_YOUR_CALM, "too_many_data_frames")`.

The original 1 KiB Hyper workaround was still incorrect. HTTP/2 permits a peer
to advertise a 512-byte stream window, or to leave only one byte of connection
capacity available. Waiting for a fixed minimum in either case prevents all
body progress and can wait forever because the peer cannot release bytes it has
never received.

This was reproduced with the released Ferrum Edge 0.9.10 macOS arm64 binary and
a standards-compliant h2 backend advertising a 512-byte initial stream window.
The backend received request headers, then zero body bytes before the request
timed out. The permanent gateway regression is
`grpc_upload_progresses_with_512_byte_backend_stream_window` in
`tests/functional/scripted_backend_h2_tests.rs`.

The upstream review's receiver-side diagnosis was also correct: h2's automatic
small-frame budget must follow runtime target-window changes made by adaptive
flow control. Ferrum carried that correction separately as h2 patch 002 until
it shipped upstream as [hyperium/h2#965](https://github.com/hyperium/h2/pull/965)
in h2 0.4.20, which Ferrum now vendors.

## Patch

Ferrum's body-write-timeout extension can poll and retain a body chunk while
send capacity is zero. The corrected Hyper patch keeps that pending chunk but
sends it as soon as any positive capacity is assigned. It does not impose a
minimum DATA-frame size:

- an empty end-of-stream chunk requires no capacity;
- a non-empty chunk waits only while assigned capacity is zero;
- hyper's body-first polling is retained, and the real length of the pending
  chunk is reserved, so an idle body cannot pin a byte of connection window;
- every positive assigned capacity still allows a legal small peer window
  and the last byte of connection capacity to make progress;
- h2 expands the reservation for the remaining buffered data after
  `send_data`.

[`hyper-min-data-frame-capacity.patch`](hyper-min-data-frame-capacity.patch)
is the complete patch against the published Hyper 1.13.1 crate with patch 001
applied. It introduces the pending-body foundation and progress regressions;
it does not require the former patch 002 or patch 004 as a preimage. Apply
[the complete ordered stack](../README.md) to reconstruct the current vendor
source, including patch 004's timeout integration.

### The reservation is the whole chunk

hyper's own pipe also polls the body first and holds the chunk until h2 assigns
capacity. Up to 1.11.0 it reserved the whole chunk, as this patch does. Since
1.11.1 ([hyperium/hyper#4149](https://github.com/hyperium/hyper/pull/4149)) it
reserves **one byte**, so that a stream waiting on a contended connection window
claims as little of it as possible, and h2 asks for the rest when it takes the
chunk.

The port to 1.13.1 keeps the whole-chunk reservation. h2 assigns no more than a
stream asked for, so with one byte reserved the pipe would hold a chunk of any
size with a capacity of one, and
[patch 005](../005-h2-small-window-coalescing/README.md) would read that as a
small window: it would wait its full 2 ms before almost every chunk that waited
for window. Ferrum's HTTP/2 throughput and small-window behaviour were measured
with the whole-chunk reservation. The cost is the one upstream avoids: on a
connection whose window is exhausted, a waiting stream with a large chunk is
assigned freed window before the streams behind it. The tests below keep the
part that must hold either way: every stream makes progress on whatever it is
assigned.

## Regression coverage

`proto::h2::ferrum_h2_flow_control_progress_tests` runs real h2 peers over an
in-memory transport. It verifies both a complete 2 KiB upload through a
512-byte peer stream window and a second stream making progress with the final
byte of connection capacity. Run it with:

```bash
cargo test --manifest-path vendor/hyper-1.13.1-ferrum-patched/Cargo.toml --features full --lib ferrum_h2_flow_control_progress
```

The ignored functional test exercises the same 512-byte window through the
actual Ferrum Edge gateway:

```bash
FERRUM_EDGE_TEST_BIN=target/debug/ferrum-edge \
  cargo test --test functional_tests \
  functional::scripted_backend_h2_tests::grpc_upload_progresses_with_512_byte_backend_stream_window \
  -- --ignored --exact
```

## Retirement plan

Retire patches 002 and 004 together when Ferrum adopts an equivalent upstream
HTTP/2 request-body write-stall bound that preserves progress for every positive
assigned capacity, or when Ferrum's HTTP/2 client moves off Hyper. Both entries
belong to the `hyper-h2-body-progress-and-timeout` co-retirement group, with
[patch 005](../005-h2-small-window-coalescing/README.md), which rewrites the
same pending-body loop to coalesce small window increments, and with
[patch 008](../008-h2-response-write-timeout/README.md) and hyper-util
[patch 002](../../upstream-hyper-util-patches/002-forward-h2-response-write-timeout/README.md),
which apply and forward patch 004's timer on the server response pipe. Upstream already
permits positive-capacity progress in its ordinary body pipe; merely adopting
that behavior does not replace Ferrum's pending-body timeout path.

Before retirement, hosted tests must verify the 512-byte stream window, final
connection byte, empty end-of-stream handling and write-stall timeout behavior
against the proposed replacement, plus patch 005's trickling-window and
lockstep-window regressions. Keep the gateway behavioral regressions and
regenerate any remaining patch stack. No compatible replacement release has
been selected or tested. The fixed 1 KiB behavior must not be restored.

h2 patch 002 (the runtime budget update) already retired independently: h2
0.4.20 ships hyperium/h2#965, and its accounting regressions still run in CI.
