# Patch 003 — dimpl drops the records it cannot use

> Governance: tracked in [docs/dependency-policy.md](../../dependency-policy.md).
> Any change to `vendor/dimpl-0.6.1-ferrum-patched/` must regenerate the
> drift manifest (`scripts/update_vendor_integrity.sh`).

## Status

| Field | Value |
|---|---|
| Patch ID | `003-record-handling` |
| Target crate | `dimpl` |
| Target version | 0.6.1, applied after [patch 001](../001-certificate-chain-and-key-zeroization/README.md) and [patch 002](../002-optional-use-srtp-offer/README.md) |
| Latest upstream audited | 0.9.0 (2026-12-21) and 0.10.0 (2026-12-23): they have their own version of most of these changes, see [Relation to upstream](#relation-to-upstream) |
| State | Applied through `vendor/dimpl-0.6.1-ferrum-patched` and `[patch.crates-io]` |
| Upstream issue / PR | Issue [algesten/dimpl#236](https://github.com/algesten/dimpl/issues/236) (handshake random). The flight-size half is fixed by [algesten/dimpl#224](https://github.com/algesten/dimpl/pull/224) (in 0.10.0). No PR yet; governed by the [fork policy](../../dependency-policy.md#deliberate-fork-policy-and-sla) |
| Owner | `@jeremyjpj0916` |

Deliberate fork — re-affirmed 2026-12-23 by @jeremyjpj0916: dimpl 0.9.0 and the 0.10.0 tag still create the handshake random only in `handle_timeout` (filed as algesten/dimpl#236); upstream has its own version of most of the other changes, but patch 001 keeps Ferrum on 0.6.1.

## Why the patch is required

DTLS runs over UDP, so an endpoint receives records that are truncated,
duplicated, reordered or stale, and RFC 6347 §4.1.2.7 and RFC 9147 §4.5.2 ask it
to discard the ones that are not valid and to keep the association. Published
0.6.1 does that for some of them and not for others.

It also decides what to queue mostly by content type. What a record is worth
depends on the phase as well: before the peer's keys are active a
protected record can only be kept for later, and afterwards a plaintext record
carries no information except that the peer may be missing the last flight.

## Patch boundary

[`dimpl-0.6.1-record-handling.patch`](dimpl-0.6.1-record-handling.patch) applies
on top of the tree of patches 001 and 002. It changes no public type or
signature.

Records:

- A protected record that is shorter than its explicit nonce and tag is dropped.
- DTLS 1.2 records in an epoch above 1 are dropped (renegotiation is not
  supported). A protected record that arrives before the peer's
  ChangeCipherSpec stays opaque until it can be decrypted, and a second copy of it
  is dropped.
- Once peer encryption is active, every plaintext record is dropped, whatever its
  type. A repeated handshake message of an earlier flight still triggers a
  resend of the current flight, until the peer is known to have completed the
  handshake. After a resend, further repeats are ignored for one retransmission
  timeout, which grows with every resend.
- Before that, only the types something consumes are queued. In DTLS 1.3 a
  protected record is queued only when its epoch bits name the handshake or the
  first application epoch.
- Application data is delivered only from records this endpoint decrypted, and in
  DTLS 1.3 only from the application epochs.
- In DTLS 1.2 a record that fails to decrypt is dropped once an earlier one has
  decrypted. Until then it is still reported, because it can mean that the two
  sides derived different keys (a PSK mismatch, for example).
- One record that cannot be used no longer takes the rest of its datagram, or the
  rest of the receive queue, with it.
- The rest of a datagram is not read once four of its records have failed to
  decrypt. The next datagram starts a new count.
- During the handshake, a fragment more than eight messages ahead is dropped. A
  datagram that does not fit the receive queue is dropped without an error; until
  the peer's keys are active, a fragment that is needed sooner takes the place of
  the last queued entry. In DTLS 1.3 it also does afterwards, except on a client
  during the handshake, which acknowledges messages it has not processed yet.
- Application data that arrives before the end of the handshake waits in the receive
  queue. A full queue gives up the last of it for a record that the handshake needs,
  and in DTLS 1.2 it does not hide the ChangeCipherSpec behind it.
- An entry of the receive queue is freed as soon as it has been used, also when an
  earlier one still waits, for example a session ticket for the one before it.
- `poll_output` drops a packet or application data that does not fit the caller's
  buffer.

Messages:

- Every list with a fixed capacity (extensions, groups, key shares, signature
  algorithms, versions, SRTP profiles, point formats, certificate types and
  authorities) reports a parse error when it is over-full, and so do lists with an
  odd or zero length where the protocol does not allow one, trailing bytes, and an
  extension that appears twice.
- The DTLS 1.3 server accepts as many key shares as there are supported groups
  (it accepted two).
- Fragments of different handshake messages can be interleaved in one datagram.
- Handshake message numbers and DTLS 1.3 epochs report an error at the end of
  their range.
- A handshake message is added to the transcript only after it has been parsed, and
  its retransmission takes its place when parsing fails, wherever the two are in
  their datagrams and records. A ClientHello or ServerHello with a malformed
  extension that dimpl reads counts as not parsed, and so does a known message with
  trailing bytes.
- When a damaged message is replaced, the other messages of its datagram stay queued.
- A retransmission that has more of a message than the fragment queued for the same
  offset takes its place, also when it is not the whole message. DTLS 1.2 dropped it as
  a duplicate, and DTLS 1.3 took only a complete one, so a message that was divided in
  another way when it was sent again never became complete.
- A message that is complete is used although a later one is queued in front of it.
- A protected DTLS 1.3 record can have up to 64 handshake messages (it had 8, and the
  rest was lost although the record was acknowledged). One with more is dropped and not
  acknowledged.
- The DTLS 1.2 ClientHello has no `supported_groups` and `ec_point_formats` extension
  when no group is configured, as is possible with PSK.
- The DTLS 1.2 client accepts only a named curve from its configured groups in a
  ServerKeyExchange.

State:

- An auto-sense endpoint keeps an inner state when the first response is an error,
  and every endpoint has its random before it handles its first datagram.
- An auto-sense client ignores a datagram that does not tell which version the server
  speaks, such as a later fragment or a protected record that overtook the ServerHello.
  It does not keep the datagram, and its timers go on. The first fragment of a split
  ServerHello tells the version by its cipher suite. When that is not in one fragment,
  the client puts the first 69 bytes of the message together, whatever the order of the
  fragments. Any fragment of a HelloVerifyRequest means DTLS 1.2. A plaintext fatal
  alert still ends the attempt, as it does for the clients of one version, also when it
  is not the first record of its datagram.
- A flight that could not be resent completely is kept for the next attempt, and a
  DTLS 1.3 flight can have any number of records (it had 12).
- Received records are copied into buffers from the pool that consumed records are
  returned to.
- While fragments of a DTLS 1.3 flight are missing, the next ACK is scheduled a
  quarter of the retransmission timeout after the last one.
- An auto-sense server stays with DTLS 1.3 once it has sent a HelloRetryRequest.
- The DTLS 1.3 client acknowledges a session ticket (`NewSessionTicket`) and ignores
  its content, because dimpl does not resume sessions. Any other handshake message
  after the handshake, except a KeyUpdate, is still `Error::RenegotiationAttempt`.
  All of this also holds for a message that shares its datagram with application data,
  which is delivered in any case.
- Messages that have already been processed are dropped one at a time, so that a new
  message in the same record is used. In DTLS 1.2 this applies to plaintext messages,
  and before it, a repeated message took its whole datagram with it. In both versions,
  what follows such a message, or a fragment that is queued already, is used unless it
  is queued itself.
- Full queues are logged at `debug`.

Timers and ACKs:

- `poll_output` asks for a `handle_timeout` call as soon as a flight, a KeyUpdate or
  a resend starts a timer, also while the handshake deadline is running. Each lost
  flight is resent by its sender.
- A completed DTLS 1.3 handshake ends the handshake deadline. The client still
  repeats its last flight until the server acknowledges it, and ends the session
  when all retries are used up.
- A HelloVerifyRequest or HelloRetryRequest is sent only in answer to a ClientHello
  and has no timer (RFC 6347 §3.2.1, RFC 9147 §3.1).
- After a DTLS 1.3 handshake, a protected handshake message that has already been
  processed is acknowledged again (RFC 9147 §5.8.1). The server keeps the keys of
  the handshake epoch for that; an application epoch with the same low bits takes
  precedence.
- An ACK can name any of the last nine transmissions of a record.
- An ACK names only records whose messages have all been processed, in increasing order,
  and it does not name records of the handshake that the client's last flight has
  acknowledged already.
- An auto-sense client keeps its ClientHello as the current flight when it has found the
  version. A server repeats a HelloVerifyRequest or HelloRetryRequest only in answer to
  another one. It asks for the `handle_timeout` call that starts its first timer at once.
- The new keys of a KeyUpdate are used for sending only after the peer has acknowledged
  it (RFC 9147 §8). Until then everything is sent with the current ones, without a
  limit of its own: the retries of the KeyUpdate end the session after about half a
  minute, and the configured limit is well below that of the cipher.
- A KeyUpdate, also one that answers the peer's, waits until this endpoint's last flight
  has been acknowledged, because it takes the place of the flight that is resent. When
  nothing is outstanding, `poll_output` asks for a `handle_timeout` call that sends the
  answer at once.

Behavior that a peer can notice: a DTLS 1.2 `NewSessionTicket` that arrives in
plaintext before the ChangeCipherSpec is ignored once the ChangeCipherSpec is
processed. A server only sends one to a client that offered the `session_ticket`
extension, which dimpl does not.

## Relation to upstream

The parser changes are upstream's 0.6.2 hunks, taken verbatim with their unit
tests, except in the DTLS 1.3 ClientHello, where only the duplicate and capacity
checks are taken. The record and state changes follow these upstream changes, but
are written against this tree:

| Upstream | Subject | First release |
|---|---|---|
| #110, #115, #118, #125 | plaintext records after encryption, records that do not decrypt, when to stop resending | 0.6.2 |
| #111, #114, #119 | list lengths, duplicate extensions, list capacity | 0.6.2 |
| #112 | records shorter than their protection | 0.6.2 |
| #150 | packets larger than the output buffer | 0.7.0 |
| #151 | fragments of different messages | 0.7.0 |
| #167 | receive buffers come from the pool | 0.7.5 |
| #224 | a DTLS 1.3 flight can have more than 12 records | 0.10.0 |
| [#144](https://github.com/algesten/dimpl/pull/144), [#174](https://github.com/algesten/dimpl/pull/174) | parse a handshake message before it enters the transcript | 0.7.0, 0.8.0 |
| [#147](https://github.com/algesten/dimpl/pull/147) | acknowledge a repeated last flight of the client | 0.7.0 |
| [#160](https://github.com/algesten/dimpl/pull/160) | start the timer of a flight while the handshake deadline is running | 0.7.3 |
| [#162](https://github.com/algesten/dimpl/pull/162) | end the handshake deadline when the handshake completes, keep the ClientHello of the auto-sense client | 0.8.0 |
| [#169](https://github.com/algesten/dimpl/pull/169) | back off resends that a repeated message triggers | 0.7.5 |
| [#173](https://github.com/algesten/dimpl/pull/173) | accept ACKs that name an earlier transmission | 0.8.0 |
| [#180](https://github.com/algesten/dimpl/pull/180) | acknowledge a repeated KeyUpdate | 0.8.0 |
| [#182](https://github.com/algesten/dimpl/pull/182) | acknowledge and ignore session tickets | 0.8.0 |
| [#207](https://github.com/algesten/dimpl/pull/207) | curve type and group in the DTLS 1.2 ServerKeyExchange | 0.10.0 |
| [#221](https://github.com/algesten/dimpl/pull/221) | a split first answer to the auto-sense client | 0.10.0 |
| [#228](https://github.com/algesten/dimpl/pull/228) | pace DTLS 1.3 handshake ACKs while a flight has a gap | 0.10.0 |
| [#230](https://github.com/algesten/dimpl/pull/230) | stop reading a datagram after four failed decryptions | 0.10.0 |
| [#233](https://github.com/algesten/dimpl/pull/233) | keep the receive queue free for the next message | 0.10.0 |
| [#234](https://github.com/algesten/dimpl/pull/234) | use a new message that follows a repeated one | 0.10.0 |

The rows with links are taken in this scope:

- #144, #174: the order of parsing and transcript, and the extension checks for
  ClientHello and ServerHello. A DTLS 1.3 server discards a ClientHello with a
  malformed extension instead of failing to parse it, because a parse error makes
  this version's auto-sense server fall back to DTLS 1.2.
- #147, #180: the repeated ACK.
- #160: the timer rule, here for DTLS 1.3 as well.
- #162: the end of the deadline, and the saved ClientHello for DTLS 1.3.
- #169: the back-off, here for DTLS 1.3 as well.
- #173: the ACK check.
- #182: as upstream. The rule for processed messages applies to all of them, not only
  to tickets.
- #207: the two ServerKeyExchange checks.
- #221: only how the auto-sense client treats a split ServerHello. Upstream ignores its
  later fragments; here the client ignores every datagram that does not tell the
  version, except a fatal alert.
- #228: as upstream.
- #230: the limit.
- #233: the queue changes. `Error::ReceiveQueueFull` stays in the public enum, but
  nothing returns it.
- #234: the messages within one record.

The rules for a message that shares its datagram with others (a damaged one, one that
is queued behind a later one, a ticket or KeyUpdate behind application data), for a
ServerHello whose cipher suite is not in its first fragment, for early application data,
for what an ACK names and for when a KeyUpdate takes effect were written for this tree.

Two alternatives were considered:

- **0.9.0** needs patches 001 and 002 ported to a different engine and API
  (structured errors, `poll_output` and send results), and meets the retirement
  condition of neither.
- **0.6.2** is API-compatible, but has only the first four rows of the table, so
  most of this patch would remain.

## Regression coverage

- `tests/unit/gateway_core/dtls_engine_record_tests.rs` drives two endpoints in
  memory through the changes above that can be observed from outside the engine,
  for DTLS 1.2, DTLS 1.3 and the auto-sense constructors, as client and as server.
  Its last group runs both on a simulated clock, calls their timers only at the
  deadlines they ask for, and loses each flight and each datagram of a handshake once.
- `tests/integration/dtls_integration_tests.rs`
  `test_frontend_dtls_session_survives_malformed_datagrams_from_its_peer` sends
  such records to Ferrum's real DTLS listener in the middle of a session.
  `test_backend_dtls13_client_repeats_its_unacknowledged_last_flight` checks that a
  backend connection keeps the engine's timers running after the handshake, and
  `test_backend_dtls_client_waits_for_the_answer_that_tells_the_version` that it
  connects although other datagrams and a reordered answer arrive first.
- The unit tests in the vendored `src/` modules mostly came with the upstream
  hunks. The `Vendored Patch Regressions` CI job compiles them; its filters
  do not select them.

The Ferrum tests must keep passing after retirement.

## Retirement

Upstream has been moving in the same direction, so this patch has no retirement
condition that keeps the fork alive on its own. Ferrum cannot adopt a newer release
until patch 001's condition is met. Then retire this patch together with the vendor
directory, once the two Ferrum suites above pass against the adopted release.

## Upstream hand-off

`issue.md` and `pr-description.md` were drafted for two parts that upstream 0.9.0
handles differently. The size of the saved DTLS 1.3 flight is fixed by
[algesten/dimpl#224](https://github.com/algesten/dimpl/pull/224). When the handshake
random is generated is filed as
[algesten/dimpl#236](https://github.com/algesten/dimpl/issues/236).
