# hyper: report a request waiting for an HTTP/2 stream by its stream's own outcome

> Governance: tracked in [docs/dependency-policy.md](../../dependency-policy.md).
> Any change to `vendor/hyper-1.13.1-ferrum-patched/` must regenerate the drift
> manifest (`scripts/update_vendor_integrity.sh`).

## Status

Deliberate fork, new with the move to hyper 1.13.1 and governed by the
[deliberate fork policy](../../dependency-policy.md#deliberate-fork-policy-and-sla).
No upstream thread covers it. Owner: Ferrum Edge maintainers. The change has no
Ferrum-specific surface and is suitable for upstream, whose maintainers accept only
[human-written](../../dependency-policy.md#deliberate-fork-policy-and-sla) reports, so
this directory has no draft. The numbers 010–013 belonged to patches that
[retired](../_retired/) with the move to hyper 1.13.1 and are not reused.

## The problem

hyper's HTTP/2 client dispatch task (`ClientTask` in `src/proto/h2/client.rs`)
gives a request to h2 with `SendRequest::send_request`. When the backend's
`SETTINGS_MAX_CONCURRENT_STREAMS` is used up, h2 queues the stream as pending
open and hyper parks the request in `fut_ctx` until the stream opens.

Before 1.13.0 a request parked there when the connection ended failed with a
misleading user error ("runtime dropped the dispatch task").
[hyperium/hyper#4275](https://github.com/hyperium/hyper/pull/4275) replaced it
with an error that depends on how the connection ended. After a graceful end,
`GOAWAY(NO_ERROR)`, the parked request now fails as **canceled**.

That claims too much. `hyper::Error::is_canceled()` is the contract for a
request that was never sent. A parked request was already given to h2, and h2
opens it and writes its HEADERS on its own as soon as a slot frees, possibly
before the dispatch task runs again. A graceful `GOAWAY` does not say either: its
first frame usually excludes no stream.

Ferrum maps `is_canceled()` on a pooled HTTP/2 connection to
`ConnectionPoolError`, a pre-wire class. A pre-wire failure may be retried
whatever the request's method (`retry_on_connect_failure`), so a wrong claim can
send one non-idempotent request twice.

hyper asks h2 a second question right after the handoff, in the same poll: whether
the connection takes more requests. If the connection has ended in between, hyper
fails the request with the connection's error. A graceful `GOAWAY` is then reported
for a request that it does not exclude and that the peer may have processed. reqwest
sends such a request again on its own, whatever Ferrum's retry settings are.

## Patch

[`hyper-h2-parked-request-outcome.patch`](hyper-h2-parked-request-outcome.patch)
applies after patches 001–009. It changes only `src/proto/h2/client.rs`.

`ClientTask::settle_handed_off` settles a request that h2 already holds when the
connection stops taking requests: a parked one, and one that was handed over in the
same poll. It polls the stream's `ResponseFuture` once:

1. If the response is there, the request goes on as usual and the caller gets it.
2. After a keep-alive ping timeout, the error is that timeout, as upstream has it.
3. If the stream has failed, that `h2::Error` is the answer. A lost transport stays
   an I/O error, and a `GOAWAY` whose last stream ID excludes the stream stays a
   remote `GOAWAY`, which is real proof that the peer did not process it. Ferrum
   reads exactly that proof in `retry::error_chain_is_protocol_nack`.
4. If the stream has no outcome, the request is reported as
   `h2::Error` with reason `CANCEL`: dropping its handles cancels the stream,
   whether or not it was opened.

None of these is `is_canceled()`, and none is the connection's `GOAWAY` unless it
excludes the stream. A request that is still in the dispatch channel
when the connection ends never reached h2 and still fails as canceled, with the
request handed back ([hyperium/hyper#4242](https://github.com/hyperium/hyper/pull/4242)).

The method runs only when a connection ends. On the request path, the patch adds one
empty `Option<Box<…>>` to the response future.

## Regression coverage

- `proto::h2::client::ferrum_parked_request_tests` in the vendored crate parks a
  second request behind a one-stream limit and ends the connection three ways:
  - `a_lost_transport_is_reported_as_one`
  - `a_goaway_that_excludes_the_stream_is_reported_as_a_refusal`
  - `a_goaway_that_does_not_exclude_the_stream_proves_nothing`

  Two more tests stop the dispatch task right after the handoff, until the client has
  read a `GOAWAY` that includes the stream:
  - `a_goaway_right_after_the_handoff_proves_nothing`
  - `a_response_that_arrived_before_the_goaway_is_delivered`
- `h2_request_waiting_for_a_stream_slot_is_not_reported_as_unsent` in
  `tests/unit/gateway_core/h2_dispatch_close_tests.rs` checks that Ferrum
  classifies such a request as one that may have reached the backend.

```bash
cargo test --manifest-path vendor/hyper-1.13.1-ferrum-patched/Cargo.toml --features full \
  --lib ferrum_parked_request
```

The `test-vendor-patches` CI job runs them in its vendored-h2 `--lib ferrum_`
pass.

## Retirement

Retire when a hyper release reports a parked request as canceled only if it
cannot have been written, or when Ferrum's HTTP/2 client moves off hyper. Then
remove this entry from `series`, the verifier's `SERIES` and the lifecycle
inventory, and regenerate `vendor/VENDOR_INTEGRITY.sha256`.
