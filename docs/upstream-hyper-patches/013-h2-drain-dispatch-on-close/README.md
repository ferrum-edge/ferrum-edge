# hyper: cancel queued HTTP/2 requests before the client dispatcher ends

> Governance: tracked in [docs/dependency-policy.md](../../dependency-policy.md).
> Any change to `vendor/hyper-1.10.0-ferrum-patched/` must regenerate the drift
> manifest (`scripts/update_vendor_integrity.sh`).

## Status

Backport of upstream PR [hyperium/hyper#4242](https://github.com/hyperium/hyper/pull/4242)
(merge commit `5634b91d607ba1b781699765b22f16fd6ec1c8b7`), with the
`Receiver::poll_close` helper it uses from
[hyperium/hyper#4222](https://github.com/hyperium/hyper/pull/4222) (merge commit
`97fff93e53f9e6a993f2d6a25d50883b7b8752a7`). Both shipped in Hyper
[v1.13.0](https://github.com/hyperium/hyper/releases/tag/v1.13.0).
Owner: Ferrum Edge maintainers.

Release hold reviewed 2026-12-22 by Ferrum Edge maintainers; latest stable 1.13.1; expires 2027-01-21.

## The problem

`SendRequest::send_request` hands a request to the HTTP/2 client dispatcher
(`ClientTask` in `src/proto/h2/client.rs`) over a tokio unbounded channel.
tokio's `UnboundedSender::send` checks that the channel is open and publishes
the message as two separate steps.

If the connection ends between them:

1. `ClientTask` returns, and its receiver is dropped. The receiver closes the
   channel and drains it, but the request is not published yet, so the drain
   finds nothing.
2. The request is then published into a channel nobody reads. Its callback
   fails with a canceled error only when the channel itself is dropped, which
   needs every sender to be gone.
3. The caller waits for the response while a sender is still held, so the
   response future never resolves.

Two callers in Ferrum hold the sender that way:

- tonic's `Channel` keeps the connection's `SendRequest` in its worker while an
  RPC waits. A data plane that reconnected at the moment its path to the control
  plane closed kept waiting for the answer to its `ConfigSync.Subscribe` until
  the bound on that wait.
- The direct HTTP/2, gRPC and mesh pools keep a `SendRequest` in the pool while
  a proxied request waits. Such a request waited for `backend_read_timeout_ms`,
  or without a limit when that is `0`, instead of failing at once.

HTTP/1 has the same gap, which Ferrum closes outside Hyper
([hyper-util patch 001](../../upstream-hyper-util-patches/001-release-h1-sender-on-dispatch-close/README.md)
and `src/proxy/h1_send_release.rs`).

## Patch

Apply [the complete ordered stack](../README.md) for reproducible vendor source.

The unified diff is
[`hyper-h2-drain-dispatch-on-close.patch`](hyper-h2-drain-dispatch-on-close.patch),
taken against the published Hyper 1.10.0 crate with patches 001 to 012 applied.

- `client::dispatch::Receiver::poll_close` closes the channel and receives until
  the channel reports its end. tokio reports the end only once every send that
  passed the open check has been published, so each such request is received and
  dropped, and dropping it fails its callback.
- `ClientTask::poll` keeps the dispatch result in `closing`, runs `poll_close`,
  and only then resolves. The previous body of `poll` moves unchanged to
  `poll_dispatch`.

A request canceled this way never reached the HTTP/2 layer, so
`hyper::Error::is_canceled()` is true and `TrySendError::take_message()` returns
the request. That is the error a request already queued at close always got, and
Ferrum's classifiers already map it to the pre-wire `ConnectionPoolError`.

Left out on purpose:

- The HTTP/1 dispatcher half of hyperium/hyper#4222. Ferrum's two HTTP/1
  measures stay in place, and are still needed with this patch.
- [hyperium/hyper#4275](https://github.com/hyperium/hyper/pull/4275), which
  changes the error of a request parked while it waits for a free stream. That
  request fails when the dispatcher ends, with or without this patch, so it
  does not hang.

A connection future that its owner drops before it finishes does not run
`poll_close`. That limit is upstream's too.

Hot path cost: one `Option` check per dispatcher poll.

## Regression coverage

`tests/unit/gateway_core/h2_dispatch_close_tests.rs` (in
`unit_gateway_core_tests`) queues a request on a connection whose transport has
ended, makes the channel report pending through tokio's cooperative budget, and
requires that the connection future waits for the channel to drain and that the
request then fails as canceled while a sender is still held.

## Retirement

Retire when the vendored Hyper 1.10.0 patch stack (patches 001–012) is rebased
onto Hyper >= 1.13.0 (which ships `hyperium/hyper#4242`), or when the vendored
Hyper crate is retired as a whole. The rebase also brings the HTTP/1 half of
`hyperium/hyper#4222`, so re-check hyper-util patch 001 and
`src/proxy/h1_send_release.rs` then.
