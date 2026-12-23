# `Protocol::from_str` matches `:protocol` tokens case-sensitively

## Summary

`h3::ext::Protocol::from_str` compares the `:protocol` pseudo-header value
byte-exactly against `webtransport`, `connect-udp`, `connect-ip`, and
`websocket`. A request carrying `:protocol = WebSocket` (or `CONNECT-UDP`)
therefore fails `try_value` in `proto/headers.rs`, and the stream is reset
with `H3_MESSAGE_ERROR` before the application sees the request.

## Why this is a bug

`:protocol` values come from the HTTP Upgrade Token Registry (RFC 8441 §4,
reused by RFC 9220 §3 and RFC 9298 §3). RFC 9110 §16.7 says that a protocol-name
token is case-insensitive, and §7.8 that recipients SHOULD use case-insensitive
comparison when matching protocol names. The `h2` crate's Extended CONNECT
path hands the token to the application unmodified, so HTTP/2 servers built on
`hyper` accept the mixed-case token while HTTP/3 servers built on `h3` reset
the stream.

## Reproduction

```rust
use std::str::FromStr;
assert!(h3::ext::Protocol::from_str("websocket").is_ok());
assert!(h3::ext::Protocol::from_str("WebSocket").is_err()); // should be Ok
```

## Proposed fix

Match each registered token with `str::eq_ignore_ascii_case` and return the
canonical constant, so `as_str()` still yields the lowercase registry
spelling. Unknown tokens keep returning `InvalidProtocol`.
