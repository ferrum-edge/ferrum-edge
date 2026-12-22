# hyper: name an HTTP/2 server preface on an HTTP/1 client connection

> Governance: tracked in [docs/dependency-policy.md](../../dependency-policy.md).
> Any change to `vendor/hyper-1.10.0-ferrum-patched/` must regenerate the
> drift manifest (`scripts/update_vendor_integrity.sh`).

## Status

Deliberate fork with no upstream filing yet, governed by the
[deliberate fork policy](../../dependency-policy.md#deliberate-fork-policy-and-sla).
Owner: Ferrum Edge maintainers.

## The problem

An HTTP/2 server speaks first: it sends a SETTINGS frame when it accepts a
connection (RFC 9113 §3.4). When an HTTP/1.1 client connects to a server that
speaks only HTTP/2, hyper's HTTP/1 client reports that answer in one of two
ways, depending on timing, and neither names the cause:

- **SETTINGS after the request head was written.** The response parser fails
  with the generic `invalid HTTP version parsed`, the same error a corrupted
  response gives.
- **SETTINGS before a request was queued.** `Conn::require_empty_read` fails
  the connection with `received unexpected message from connection`. The error
  goes to the connection task. A request that is then queued gets `Canceled`
  ("connection closed") with no source.

Ferrum must tell "this server speaks another protocol" apart from "this server
is broken", because only the second one may count against backend health.
hyper already has the right error for the mirrored case (an HTTP/1 server that
receives the HTTP/2 client preface): `Error::is_parse_version_h2()`.

## Patch

Apply [the complete ordered stack](../README.md) for reproducible vendor source.
The unified diff is
[`hyper-h1-client-http2-server-preface.patch`](hyper-h1-client-http2-server-preface.patch),
taken against the published Hyper 1.10.0 crate with patches 001 to 012 applied.
It changes only `src/proto/h1/conn.rs`:

- `Conn::has_h2_server_preface` recognizes the nine-byte header of a non-ACK
  SETTINGS frame on stream 0 with a valid length. It is always false for a
  server connection. No HTTP/1 response can start with those bytes.
- `on_parse_error` returns `Error::new_version_h2()` when the unparsed bytes
  start with that header, so `is_parse_version_h2()` is true for the caller.
- `require_empty_read` keeps such bytes buffered instead of failing the
  connection (`poll_hold_h2_server_preface`). The next request then fails on
  them with the same named error, whichever side won the race. `encode_head`
  asks for one more read, because the transport will not wake the task for bytes
  that are already buffered.

A connection that holds a preface is still an idle connection:

- It keeps reading the transport until the read is pending, so the task is
  registered for the peer's close or reset, and either one ends the connection.
- It holds at most one maximum-size SETTINGS frame plus the read that crosses
  that size. A peer that keeps sending frames ends the connection.
- The read side is marked blocked, so the dispatcher does not re-poll it.

Every other unexpected byte on an idle connection still closes it at once, and
a connection that receives nothing while idle takes the same path as before.

Hot path cost: one check of the empty read buffer for each request head. The
full header check runs only when unparsed bytes are waiting.

## Why the gateway cannot decide this without the patch

- After the request head was written, hyper's error is `is_parse()`. That
  predicate covers every malformed response, so the gateway would have to
  combine it with the target's recorded h2c support. A backend that serves both
  protocols on one port and sends a corrupt HTTP/1.1 response would then be
  excused.
- When SETTINGS win the race, the error has no public predicate, and a request
  queued after the connection task ended gets `is_canceled()` with no source.
  That is exactly what a request on a connection the backend closed gets, so
  excusing it would also excuse real closes.
- Ferrum could watch the first bytes itself on the connections it dials, but
  not on reqwest's, whose transport type is opaque to a connector layer.

## Regression coverage

`tests/unit/gateway_core/h1_client_http2_server_preface_tests.rs` (in
`unit_gateway_core_tests`) drives `hyper::client::conn::http1` over an
in-memory pipe: SETTINGS before the request, SETTINGS after the request, a
request with a body that is still pending, a held connection that closes on EOF
and stays parked until then, a peer that keeps sending frames, and controls for
other unexpected bytes, an ordinary malformed response and an ordinary
keep-alive connection.

## Retirement

Retire when hyper reports an HTTP/2 server preface on an HTTP/1 client
connection as `is_parse_version_h2()` for both orders, or when the vendored
Hyper crate is retired as a whole. Then remove this entry from `series`, the
verifier's `SERIES` and the lifecycle inventory, and regenerate
`vendor/VENDOR_INTEGRITY.sha256`.
