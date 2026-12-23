# hyper: reset only the stream on HTTP/2 CONNECT with nonzero Content-Length

> Governance: tracked in [docs/dependency-policy.md](../../dependency-policy.md).
> Any change to `vendor/hyper-1.10.0-ferrum-patched/` must regenerate the drift
> manifest (`scripts/update_vendor_integrity.sh`).

## Status

Fixed upstream by the third-party PR
[hyperium/hyper#4235](https://github.com/hyperium/hyper/pull/4235) (merge commit
`88520c3eaea391f8ba49591a84f8439998b76191`), which shipped in Hyper
[v1.13.0](https://github.com/hyperium/hyper/releases/tag/v1.13.0). The patch is
held until the vendored stack moves to Hyper 1.13.x.
Owner: Ferrum Edge maintainers.

Release hold reviewed 2026-12-23 by Ferrum Edge maintainers; latest stable 1.13.1; expires 2027-01-22.

## The problem

In Hyper 1.10.0 (`src/proto/h2/server.rs`), when an HTTP/2 server connection
receives a `CONNECT` request carrying a nonzero `Content-Length` header, the
accept loop resets that stream with `INTERNAL_ERROR` and immediately executes
`return Poll::Ready(Ok(()))` instead of `continue`. Returning `Poll::Ready(Ok(()))`
terminates the entire HTTP/2 connection driver cleanly before the service
handler runs, tearing down all healthy sibling streams on the same connection
(including multiplexed ServiceWaypoint L7 HBONE tunnels).

## Patch

Apply [the complete ordered stack](../README.md) for reproducible vendor source.

The change is confined to `src/proto/h2/server.rs`. The unified diff is
[`hyper-h2-connect-content-length-stream-reset.patch`](hyper-h2-connect-content-length-stream-reset.patch),
taken against the published Hyper 1.10.0 crate with patches 001 to 009 applied.

- Replace `return Poll::Ready(Ok(()))` with `continue` after
  `respond.send_reset(h2::Reason::INTERNAL_ERROR)` on an HTTP/2 `CONNECT`
  request with nonzero `Content-Length`, so only the malformed stream is reset
  and sibling streams continue unaffected.

## Regression coverage

- `proto::h2::server::ferrum_connect_content_length_tests::ferrum_h2_connect_nonzero_content_length_resets_only_stream`
  in the vendored crate sends an HTTP/2 `CONNECT` with `content-length: 5` and
  asserts that only that stream resets with `INTERNAL_ERROR` while a sibling
  `GET` request on the same HTTP/2 connection still returns `200 OK`.

```bash
cargo test --manifest-path vendor/hyper-1.10.0-ferrum-patched/Cargo.toml --features full \
  --lib ferrum_connect_content_length
```

## Retirement

Retire when the vendored Hyper 1.10.0 patch stack moves to Hyper >= 1.13.0 (which
ships `hyperium/hyper#4235`), or when the vendored Hyper crate is retired.
