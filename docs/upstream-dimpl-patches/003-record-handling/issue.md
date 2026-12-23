> Draft from before filing. The flight-size half is fixed upstream by
> [algesten/dimpl#224](https://github.com/algesten/dimpl/pull/224) (tag 0.10.0); the
> handshake-random half is filed as
> [algesten/dimpl#236](https://github.com/algesten/dimpl/issues/236).

### Summary

Two places in the DTLS state machines depend on something outside of them:

- The DTLS 1.3 engine saves the records of the current flight for retransmission in
  an `ArrayVec` of 12 entries. How many records a flight has depends on the size of
  the local certificate and on the configured MTU. The DTLS 1.2 engine uses a `Vec`.
- `Client` and `Server` (DTLS 1.2 and 1.3) generate their handshake random in
  `handle_timeout`. An application that calls `handle_packet` first reaches a state
  that expects the random to exist.

### Impact

A DTLS 1.3 endpoint with a large certificate, or with a small MTU, needs more
records than the saved flight has room for. The second point is an ordering
requirement on the caller that the API does not express.

### Proposal

- Use a `Vec` for the saved DTLS 1.3 flight, as DTLS 1.2 does.
- Generate the random before the first packet or timeout is handled, whichever comes
  first.
