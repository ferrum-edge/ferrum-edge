## Summary

- The saved DTLS 1.3 flight is a `Vec`, as in the DTLS 1.2 engine, so its size
  follows the local certificate and the MTU.
- All four endpoints generate their handshake random in one helper that runs at the
  start of both `handle_packet` and `handle_timeout`.
- If a saved record cannot be created again, the whole flight stays saved for the
  next attempt.

## Why

See the issue. No behavior changes for an application that calls `handle_timeout`
first and uses a small certificate.

## Tests

- A DTLS 1.2 and a DTLS 1.3 handshake with an MTU of 200 bytes and a large
  certificate message complete.
- A server that was never given a timeout answers a ClientHello with a ServerHello,
  for DTLS 1.2, DTLS 1.3 and the auto-sense constructor.
