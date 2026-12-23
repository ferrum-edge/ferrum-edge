ext: parse `:protocol` tokens case-insensitively

Fixes #NNN

## Motivation

RFC 9110 §16.7 makes protocol-name tokens case-insensitive, and the
`:protocol` pseudo-header carries HTTP Upgrade Token Registry values
(RFC 8441 §4, RFC 9220 §3). `Protocol::from_str` currently matches them
byte-exactly, so a client sending `:protocol = WebSocket` gets an
`H3_MESSAGE_ERROR` stream reset instead of reaching the application.

## Changes

- `Protocol::from_str` compares `webtransport`, `connect-udp`, `connect-ip`,
  and `websocket` with `eq_ignore_ascii_case` and returns the canonical
  constant (`as_str()` stays lowercase).
- Unknown tokens still return `InvalidProtocol`.
- Unit tests: round-trip of every registered token, mixed- and upper-case
  spellings, and rejection of unknown tokens.

No public API changes.
