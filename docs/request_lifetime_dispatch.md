# Authorization lifetime during backend dispatch

An admitted HTTP-family request keeps the absolute authorization deadline accepted at receipt.
Activity, connection establishment, a retry, or a rewritten `grpc-timeout` header cannot extend it.
The earliest authorization, client RPC, or applicable operator phase bound wins; its source is
captured when the phase starts, so late observation cannot change the terminal's attribution.
The streaming response and upload contract (including the gateway-owned response and upload
pumps) is in [stream_authorization_lifetime.md](stream_authorization_lifetime.md).

| Dispatch | Acquisition and readiness | Handoff and response headers | Buffered response |
| --- | --- | --- | --- |
| Native gRPC over H2, mesh mTLS, or HBONE | Client RPC deadline plus authorization, before sender acquisition | Synchronous gate before actual enqueue; actual adapter handoff determines pre-wire/post-wire attribution | Collection inherits authorization and the existing client/read regime; an in-place pre-commitment check runs before the committed observers and again before the single transaction summary |
| Sidecar mesh mTLS, including the Unix h2c carrier | Same composed lifetime for checkout and readiness; readiness also keeps its connect budget | Last synchronous check before `send_request`; composed authorization/client/read header wait | Shared response collection and pre-commitment gate |
| Native H3 backend | All plain H3 frontend routes, including streamed uploads, carry the same plan through TLS checkout and fresh or cached acquisition | A check before every send-future poll bounds QUIC stream-credit readiness and HEADERS; upload and response-header waits inherit the plan | Retained collection inherits the same absolute authorization and client deadline |
| H3 to gRPC bridge | Buffered frontend drain, sender acquisition, and every retry use the same admitted plan | The upload pump owns expiry independently of backend polling; the channel guard rejects already-queued frames; shared gRPC send/header bounds apply | Shared gRPC collection, then an authorization gate before client HEADERS |

Already-elapsed bounds refuse before polling acquisition or send work. A native H3 response-header
wait for a request with no authorization plan and no client deadline keeps only the read timeout
the receive already applies, with no second timer. A cold H3 connection that was established is
never reclassified as a connect timeout because its task woke after the connect instant; the
per-poll send gate still enforces the lifetime. Checkout polls precede timer creation, so an
immediately available sender takes no timer-wheel lock. A completed acquisition error has no later
handoff gate: it checks the captured bound before exposing the connection error. H3 send work
checks the deadline on every poll because opening a QUIC stream and writing its HEADERS can suspend
separately. There is no await between the final check and the poll that can commit the request.

Authorization expiry is one gateway decision, recorded through the request's shared latch. It is
never retried and does not train circuit breakers, passive health, or backend admission. A buffered
native gRPC response that was collected within the lifetime is a real backend outcome: it is
recorded before response hooks run, so neither a client disconnect during those hooks nor a later
pre-commitment terminal releases it as neutral. The actual request handoff marker is retained
separately from the neutral backend-health class, including in retry attempts and dispatch
diagnostics. A sidecar readiness timeout uses its captured connect, client, or authorization winner
even when the task wakes after all deadlines have elapsed. Before client commitment, native gRPC
receives HTTP 200 with `grpc-status: 16`; gRPC-Web receives the corresponding body-framed terminal,
and plain HTTP receives the fixed 401 response. On the buffered native gRPC path the terminal
replaces the response in place, so the request writes exactly one transaction summary, carrying
`grpc-status: 16` and the bounded termination class. For an authenticated request that summary is
handed to bounded detached delivery rather than awaited, as on the H1/H2 path, so no await
separates the final check from the client-visible response. Terminal writes use the existing
bounded post-expiry grace. Once a response has committed, the existing streaming body/relay
authorization owner governs termination and accounting.

A fully-streamed native gRPC dispatch runs its handoff gate before it moves the client's
unreplayable upload into the backend request. A refusal there is pre-wire, so the unread upload
returns to the caller exactly as after a failed sender acquisition, and the caller ends it only
after the Trailers-Only response (HTTP/2) or after HEADERS+FIN (HTTP/3).

Native H3 retains the pool's HEADERS-completion wire boundary: `send_request` returns only after
its HEADERS write completes. Earlier polls can have offered a partial HEADERS frame while the
future remains pending. The per-poll lifetime gate cancels that future before any later poll,
and gateway lifetime errors suppress replay regardless of the pool's wire flag. A finer marker
for partial HEADERS submission would require a transport adapter or vendored API change.

Every native H3 upload owns a reset guard from completed request HEADERS until successful upload
`finish`. Expiry, write failure, malformed trailers, oversize bodies, and cancellation reset the
backend send half with `H3_REQUEST_CANCELLED`; dropping Quinn's send stream alone would turn a
partial upload into clean EOF. This covers buffered bodies, borrowed H3 frontend streams, and
Hyper `Incoming` uploads, including cancellation while waiting for more frontend DATA.

An HTTP/2 frontend upload has the matching rule. Every streaming upload adapter relaying an HTTP/2
client's `Incoming` requires the client's own `END_STREAM` before it ends the backend upload, and a
client's `RST_STREAM(NO_ERROR)` counts as an end without it. This covers
native gRPC, the direct HTTP/2 pool, the reqwest path, the direct HTTP/1.1 pool, sidecar mesh
mTLS, HBONE, Unix sockets, and the native HTTP/3 backend. When the gateway-owned upload pump owns
the client body, the pump applies the same check. A reset client instead yields a CANCEL error. An
HTTP/2 backend sees `RST_STREAM(CANCEL)`. An HTTP/1.1 backend sees an aborted body and a closed
connection, never the terminal chunk. A native HTTP/3 backend sees its request stream reset with
`H3_REQUEST_CANCELLED`, never a FIN. The request ends as a `499` client disconnect, except after a
`NO_ERROR` reset: that does not say the client left, so it is an incomplete upload (`400`). HTTP/1.1
frontends skip the check: a valid chunked EOF need not update `is_end_stream()`.

Buffered request intake applies the same check. A body the gateway collects before dispatch (the
early `before_proxy` prebuffer, which also prepares HBONE and sidecar mesh-mTLS bodies, the H1/H2
retry and body-plugin collect, the native HTTP/3 backend collect, and the native gRPC buffered
collect) is read through the same END_STREAM gate. hyper drops the service future on a client
reset only while that future is pending, so a collect that read the last DATA and a reset in
the same poll fails as a client disconnect, and nothing is dispatched: a `499` on the HTTP paths, and gRPC `CANCELLED` on the native gRPC collect.

When hyper drops the service future instead — the reset arrives while the handler is pending, or an
HTTP/1.1 client closes its connection — no handler code runs at all. The request's
`ClientAbortScope` (`src/proxy/client_abort_scope.rs`, issue #6768) owns the request context for the
handler's lifetime (the WebSocket upgrade handler borrows it too), so the drop still settles the
request's one terminal: a `499` client abort with the `client_disconnect` error class (gRPC:
`CANCELLED`), through the plugin `log` chain when the route has plugins and the runtime terminal
counters otherwise. It applies to every cancellation point before the response head: the upload,
plugin phases, backend acquisition, the WebSocket upgrade handshake, and the wait for backend
response headers. The scope settles in the same poll the handler returns in. It calls the drop a
`499` client abort only on positive evidence of the client's cancellation: the HTTP/2 peer's reset
or a lost transport, which the vendored hyper reports while it drops the stream (Hyper patch 006),
or an HTTP/1.1 client EOF. A reset the gateway's own HTTP/2 stack sent for a protocol violation is a
`400`; a connection the gateway closed itself (withdrawn trust, a sibling's authorization-lifetime
close, shutdown teardown after the drain wait) or an unattributed HTTP/2 drop is a `444`. A request
whose own terminal log was being delivered keeps that record (the log funnel finishes the sinks
that had not started in detached delivery, never re-invoking one that had) and has its status
counted once.

When the dispatcher cancels a pump whose client has already reset, the pump looks past the DATA
still buffered ahead of that reset, so the backend gets the client's `CANCEL` rather than the
`INTERNAL_ERROR` of the gateway's own cancellation. Flow control limits that DATA to one frontend
stream window (`FERRUM_FRONTEND_H2_INITIAL_STREAM_WINDOW_SIZE`), so the probe reads up to one
window, in at most one poll per 4 KiB of window (capped at 8,192) plus 16. It stops at the first
frame past one window, because such a client is still streaming. A client that filled its window
with smaller frames than that can still be missed: its backend sees `INTERNAL_ERROR`, which is
still a reset and never a complete body.

The native gRPC buffered collect reports every failed read of the client's upload (a `CANCEL` or
`NO_ERROR` reset, or a dropped connection) as the client's own cancellation. The gateway
answers Trailers-Only `grpc-status: 1` (`CANCELLED`), runs the reject-path hooks, and logs the
request under `rejection_phase` `client_disconnect_buffered_grpc_upload` with the
`client_disconnect` error class. It releases a circuit-breaker probe and any backend admission
taken for the body neutrally, and dials no backend.

An HTTP/3 frontend upload has its own form of the rule. A trailer section ends the request body
but not the request stream, so a streamed HTTP/3 upload ends the backend upload only after the
client's FIN, read with `recv_trailers`. A client that resets the stream after its trailers, with
any code including `H3_NO_ERROR`, or loses its connection there, has cancelled the request. No
streaming path completes it at the backend, and none charges it to backend health. Each path
records the same outcome as for a reset in the middle of the body.

### Client-abort terminal convention

A client-origin abort before response headers are committed is recorded the same way on every
HTTP-family path (issue #6772). The cases are a request-stream reset with any code (`H3_NO_ERROR`
included), `STOP_SENDING` on the response, or a connection the client closed (a close it sent, or a
stateless reset). An idle-timeout expiry is not one: it fires locally even while the client is still
reachable, for example while a completed upload waits on a slow backend, so it is the gateway-closed
terminal. The paths are H1/H2 buffered intake, the native
HTTP/3 backend, both HTTP/3 bridges, and native gRPC:

| Signal | Recorded value |
|---|---|
| HTTP transaction log and request metrics | `499` (nginx's "client closed request") |
| Native gRPC outcome | `CANCELLED` (1), logged under HTTP `200` with `grpc_status: 1` |
| `error_class` | `client_disconnect` |
| `client_disconnected` | `true` |
| Circuit breaker, passive health, adaptive concurrency, HTTP/3 capability | not charged |

`499` is a log and metrics value. The gateway does not send a `499` to a client that has gone. When
the client is still reachable on the response direction, gRPC paths send `CANCELLED` trailers and
plain HTTP paths reset the HTTP/3 response with `H3_REQUEST_CANCELLED`. Neither reports an upstream
`502` or `UNAVAILABLE`.

Only a proven client action selects this terminal (`ProvenClientAbort` in
`src/proxy/client_abort.rs`). A failed read of the upload is classified positively by one shared
classifier (`stream_util::classify_h3_request_read_error`) on buffered and streamed paths alike. A
peer reset, or a connection the peer closed, is an abort. A frame error h3 closes with a
protocol error code, or an undecodable or oversized trailer section, is malformed input. Anything
else, including the gateway's own graceful `H3_NO_ERROR` close and Quinn's `LocallyClosed`, is the
gateway's own close. A response-direction or connection watcher proves an abort only through a
`STOP_SENDING` or a close the peer caused (`PeerConnectionSignal::closed_by_peer`). The watcher
records its own typed result, so a later teardown cannot change it. On the HTTP/3 to gRPC bridge,
the frontend terminal needs two pieces of evidence: the channel body handed the upload failure to
hyper, and the returned error is the gateway's own HTTP/2 reset (neither received from the backend
nor raised by h2 for a backend protocol violation). A backend reset that wins that race, a
connection failure, and an I/O failure keep their status and their health charge.

An HTTP/1.1 or HTTP/2 client upload streamed to a native HTTP/3 backend is classified by the H1/H2
relayed-upload predicate (`upload_pump::client_upload_error_fault`), not by error text (issue
#7187): a reset or `GOAWAY` the client sent, or a reset, aborted, or broken connection, is a client
abort; any other read failure, and an HTTP/2 stream that ended without `END_STREAM`, is a malformed
upload (`400`). An upload over the effective request-body limit is the typed `413` on every native
HTTP/3 path.

The `client_disconnect` class alone does not select the client-abort terminal, because that class
also marks terminals the gateway chose while the client may still be connected. Each terminal keeps
its own status:

| Terminal | HTTP | gRPC |
|---|---|---|
| Client abort before response headers | `499` | `CANCELLED` |
| Malformed upload (undecodable DATA or trailers, or a frame after the trailers) | `400` | `INVALID_ARGUMENT` |
| Gateway closed the client's stream or connection | `503` | `UNAVAILABLE` |
| Client RPC deadline or stalled client upload | `504` | `DEADLINE_EXCEEDED` |
| Expired authorization lifetime | `401` | `UNAUTHENTICATED` |
| Backend failure | `502` (`504` for a backend timeout) | `UNAVAILABLE` (`DEADLINE_EXCEEDED`) |

The client-abort, malformed, and gateway-closed terminals are all neutral for backend health, and
each request is recorded once. The streamed native HTTP/3 dispatch, the native HTTP/3 gRPC backend
open and header wait, and the streaming HTTP/3 to gRPC bridge watch the client's response direction
until the backend's response head arrives. On those paths, a client that cancels after a clean upload
FIN while the backend withholds its head is a client abort, not a backend timeout. A settled backend
result or a deadline wins a simultaneous cancel. The buffered native HTTP/3 retry loop does not watch
yet. There, such a cancel stays unobserved until the backend answers or its own timeout fires, and it
is never recorded as a client abort. A frontend-selected gRPC terminal write is bounded by the shared
terminal-write grace, so a client that leaves its response direction open without flow-control
credit cannot hold the request's accounting.

After response headers are committed, the committed status stays. A later client abort only marks
the transaction `client_disconnected` and incomplete. A gRPC status is committed with the trailers,
so a native gRPC RPC the client cancels mid-response still ends `CANCELLED`, and the log
records that status under the committed HTTP `200`, never a fallback `UNKNOWN`. That holds on
HTTP/1.1, HTTP/2 and HTTP/3, whether the client aborts its upload or cancels after its request
already ended (a server-streaming call it no longer needs). A status that reached the gateway
first stands: the backend's trailer or Trailers-Only status, or a gateway-selected terminal such
as a client deadline (`DEADLINE_EXCEEDED`) or an authorization-lifetime expiry
(`UNAUTHENTICATED`). A stream that ends without a terminal status while the client is still
connected stays `UNKNOWN`, and so does one whose HTTP/3 connection the gateway itself closed
(an idle-timeout expiry or a shutdown) or whose trailer section the gateway's HTTP/3 encoder
refused; the response stream is then reset, never finished without a status. On HTTP/1.1 and HTTP/2 the backend's trailer counts once the response body yields it
to the frontend connection: a trailer still queued behind flow-controlled DATA when the client
cancels (in the response coalescer, or in the client-deadline response pump) is not observed,
so that call is recorded `CANCELLED`. After the request has ended, an HTTP/3 relay learns of
the cancellation when its next response write fails; a client that cancels while the backend
sends nothing is recorded when the backend next writes or a timeout ends the stream. On the HTTP/3 to gRPC
bridge the relay has already reset the response when the backend body fails, so `CANCELLED` is
recorded but cannot be written. A failed write of response headers the backend already produced
keeps the backend's status, as nginx does.

Per path, for a streamed upload:

- Native HTTP/3 backend: the backend request stream is reset with `H3_REQUEST_CANCELLED`, never
  finished. The client's response is reset with `H3_REQUEST_CANCELLED`, and no gateway `502` is
  written. The request is logged and counted as `499` / `client_disconnect`. Backend health, the
  circuit breaker, and the HTTP/3 capability are not charged.
- Native HTTP/3 gRPC and the HTTP/3 to gRPC bridge: the backend stream is reset
  (`H3_REQUEST_CANCELLED`, or an HTTP/2 reset instead of `END_STREAM`). The RPC is answered
  `CANCELLED` when the response direction is still open, and is recorded `client_disconnected` with
  error class `ClientDisconnect` either way.
- Plain HTTP/3 to HTTP bridge: the request body ends with an error. An HTTP/1.1 backend sees an
  aborted body and a closed connection, never the terminal chunk. An HTTP/2 backend sees its stream
  reset. The client's response is reset with `H3_REQUEST_CANCELLED`, and the request is recorded as
  `499` / `client_disconnect`.

A malformed upload on these paths is `400` / `INVALID_ARGUMENT` (once response headers are
committed, the HTTP status stands and a gRPC call is logged `INVALID_ARGUMENT`), and a stream the gateway ended is
`503` / `UNAVAILABLE`. Both are neutral for backend health. On the plain bridge both are logged
without a write, and the response is reset because the stream has failed. The buffered plain and
mesh bridges reset a departed plain-HTTP client's response too: they run the cancellation hooks and
log `499`, but never write it.

### Plain bridge backend body abort

On the plain bridge the dispatch loop also aborts the backend body itself whenever it gives up on
the request before a backend response: the client's STOP_SENDING on the response, a lost
connection, the response-header wait or route deadline (`504`), and the upload deadline. A backend
still receiving the upload when the gateway answers `504` therefore sees it aborted, never a
truncated body accepted as complete. The one halt that still ends the body cleanly follows an early
backend response head: the backend has committed its response, and an erroring HTTP/1.1 request
body would cut it. The plain bridge never forwards the client's `Content-Length`, so the backend
body is chunked (HTTP/1.1) or ended by `END_STREAM` (HTTP/2) and a declared length cannot complete
it before the reset arrives. A client that sends trailers but delays its FIN holds that body open
until the response-header wait answers `504`, as on the native paths. The buffered HTTP/3 drains
apply the same end-of-stream read before dispatch (see [HTTP/3](http3.md)).

The streaming body classifier, `classify_reqwest_error`, and the direct HTTP/1.1 pool's hyper error
classifier never count this gateway-initiated reset as a backend failure (see
[error classification](error_classification.md)). Every HTTP/1.1 and HTTP/2 dispatcher (the direct
HTTP/1.1 and HTTP/2 pools, reqwest, native gRPC, sidecar mesh-mTLS, HBONE, and Unix sockets)
first asks whether a `send_request` failure before response headers is
the gateway's own request body ending the exchange. That proof is typed: hyper's HTTP/1.1 client
(the direct pool, reqwest, HBONE's inner client, the Unix-socket pool) fails the exchange with a
user body error carrying the
body's error, and its HTTP/2 client (the direct pool, native gRPC, sidecar mesh-mTLS, Unix h2c)
fails the response wait with a stream reset h2 records as user-initiated. A reset or `GOAWAY` the backend sent, a backend close,
and an I/O failure are not that proof. When it holds, the dispatcher names the cause from the
upload's typed terminals, the same ones the direct-HTTP/2 early-response refusal reads (issue
#6314):

- The client's upload failed first: the gateway-owned pump's `SourceError` terminal, or, with no
  pump, the body adapter the transport polls, which then reads only the client body. Where that body is read,
  the typed error is reduced to a fault and nothing else is kept. Only typed proof the client
  is gone counts as a departure: an HTTP/2 `RST_STREAM` or `GOAWAY` the client sent, or a reset,
  aborted, or broken connection. An early EOF does not count: a client may half-close its write
  side mid-upload and keep reading. Neither does an HTTP/2 stream that ended without `END_STREAM`
  and without a reset the client sent, or with a `NO_ERROR` reset from the client, a body hyper's HTTP/1.1 decoder rejected, or a stream h2
  reset because the client broke the protocol. Each of those is a malformed or incomplete upload.
  - The client is proven gone: a client-closed request, `499` with `{"error":"Client disconnected"}`
    (Trailers-Only `CANCELLED` for gRPC). The terminal transaction summary is marked
    `client_disconnected`, which also feeds the client-disconnect counter, exactly once. That
    mark comes from the dispatcher's proof, never from the `client_disconnect` class alone. The
    client's transport cannot carry a response, so the `499` is what the logs and request
    metrics record.
  - The upload was malformed or incomplete, or no fault was recorded: a response is still
    deliverable, so it is a bad request, `400` with `{"error":"Malformed request body"}`
    (`INVALID_ARGUMENT` for gRPC), never a `499`, and not marked `client_disconnected`.
  - Both carry the health-neutral `client_disconnect` error class: the circuit breaker, passive
    health, least-latency samples, and adaptive concurrency are not charged, and
    `connection_error` stays `false`, so neither is replayed as a connect failure.
  - A gRPC refusal's status is recorded for the transaction summary and request metrics from its
    Trailers-Only headers (`grpc_status` `1` or `3`), not synthesized as `UNKNOWN`.
- The admitted stream's authorization lifetime ended the upload: the same health-neutral
  authorization terminal as the response-header wait.
- The pump's backend write watermark ended it: the same backend-charged `504`
  (`read_write_timeout`, gRPC `DEADLINE_EXCEEDED`) as the watermark arm of the header wait.

Any other cause keeps the previous classification. A failure that is not that proof, including a
backend `CANCEL`, `NO_ERROR`, or `REFUSED_STREAM` reset, is still `protocol_error` and still
charged to the target, and a canceled dispatch of a replayable body is still the pre-wire
`connection_pool_error`. A replayable body has no client source to fail, so a gateway reset there
names only the authorization or write-watermark cause. A route deadline cancels the whole attempt
instead and is attributed by the route-deadline wrapper (`504`, charged only when the backend held
the attempt). Once response headers have arrived a streamed response keeps the backend status, and
a later upload failure is handled by the response-body classifiers above. A response the gateway
is still buffering has committed nothing to the client: when its read fails because the client's
own upload failed, with no backend reset, `GOAWAY`, or transport error in that read, the request
ends with the same `499` or `400` as above. A client that disappears after its
upload completed ends no backend upload, so it relays no reset through these dispatchers: its
request handler is dropped, or it runs to completion.

## Request-future stack boundaries

The frontend admission wrapper, ordinary backend dispatch, direct H1/H2
dispatch, and H3 request exchanges construct their bounded futures out of
line without a per-request box. The large routing handler and the remaining
large transport and connection-setup children keep their boxed boundaries.
These factories are synchronous and do not spawn tasks: request guards,
task-local affinity, deadlines, and cancellation remain with the same task.

The frontend and backend state-budget test measures the concrete futures as
well as the frontend boundary. H3 has separate request and connection-setup
state budgets and cold-dispatch tests on ordinary Tokio worker stacks.
Coroutine-state size is not a measurement of the compiled poll-frame size;
real listener, cancellation, and protocol tests remain required alongside
the state ceilings when changing these boundaries.
