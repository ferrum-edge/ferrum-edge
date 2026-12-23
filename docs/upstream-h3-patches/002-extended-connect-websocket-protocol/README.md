# Patch 002 — h3 case-insensitive Extended CONNECT `:protocol` tokens

## Status

| Field | Value |
|---|---|
| Patch ID | 002-extended-connect-websocket-protocol (directory name kept from the original `:protocol = websocket` patch) |
| Target crate | `h3` |
| Target version | 0.0.9 — the vendored crate at `vendor/h3-0.0.9-ferrum-patched` |
| State | **Applied via vendored crate at `vendor/h3-0.0.9-ferrum-patched`** |
| Upstream issue | _Deliberate fork — unfiled upstream (see hand-off below + [policy](../../dependency-policy.md#deliberate-fork-policy-and-sla))_ |
| Upstream PR | _Deliberate fork — unfiled upstream; no published fork ref yet (see hand-off below + [policy](../../dependency-policy.md#deliberate-fork-policy-and-sla))_ |
| Tracks | Ferrum Edge RFC 9220 (WebSocket-over-HTTP/3) and RFC 9298 (CONNECT-UDP) Extended CONNECT |

## History: what h3 0.0.9 absorbed

On h3 0.0.8 this patch added the `websocket` value to `h3::ext::Protocol`
(as `Protocol::WEB_SOCKET`). Without it, `:protocol = websocket` was refused at
the HEADERS layer and RFC 9220 could not be reached. h3 0.0.9 ships that value
upstream as `Protocol::WEBSOCKET`, alongside `CONNECT_IP`. Ferrum now uses the
upstream constant, so the variant half of this patch is retired.

## Why the patch still exists

h3 0.0.9's `Protocol::from_str` matches tokens byte-exactly
(`"websocket" => …`). `proto/headers.rs::try_value` turns a mismatch into
`HeaderError::invalid_value`, and the request stream is reset with
`H3_MESSAGE_ERROR` before the application ever sees the request. So
`:protocol = WebSocket` or `:protocol = CONNECT-UDP` is refused as malformed.

`:protocol` values are HTTP Upgrade Token Registry entries (RFC 8441 §4,
RFC 9220 §3). RFC 9110 §7.8 says a protocol-name token is case-insensitive and
recipients SHOULD compare it case-insensitively. Ferrum's HTTP/2 frontend
already accepts the mixed-case token, so exact matching on HTTP/3 alone would
be a protocol-parity regression.

The remaining patch is a single function. `Protocol::from_str` compares each
registered token (`webtransport`, `connect-udp`, `connect-ip`, `websocket`)
with `eq_ignore_ascii_case` and yields the canonical constant, so the
application always sees the lowercase token from `as_str()`. Unknown tokens
are still refused exactly as upstream refuses them.

## Files

| File | Purpose |
|---|---|
| `issue.md` | Bug report for hyperium/h3 (case-sensitive `:protocol` parsing). |
| `pr-description.md` | PR description for the fix. |
| `h3-ext-rs.patch` | Unified diff against stock `h3` 0.0.9 (`h3/src/ext.rs`), the first patch in the ordered stack (002–005, then 007). Its tests use a `match`-based parse helper because `InvalidProtocol` has no `Debug`. |

## Hand-off — how to file the upstream issue + PR

1. **Open the issue.** GitHub → hyperium/h3 → New issue → paste `issue.md`. Capture the issue number.
2. **Update `pr-description.md`** — replace the `Fixes #NNN` placeholder with the real number.
3. **Push the fork branch.**
   ```bash
   git clone https://github.com/jeremyjpj0916/h3.git
   cd h3
   git checkout -b fix/protocol-token-case-insensitive
   git apply <ferrum-edge>/docs/upstream-h3-patches/002-extended-connect-websocket-protocol/h3-ext-rs.patch
   cargo test -p h3 ext::tests
   git commit -am "ext: parse :protocol tokens case-insensitively"
   git push origin fix/protocol-token-case-insensitive
   ```
4. **Open the PR** with `pr-description.md` as the body and link the issue.
5. **Update this README**, `docs/vendored-patch-lifecycle.json`, and the
   `docs/dependency-policy.md` inventory row with the issue and PR numbers.

## Ferrum consumers of `:protocol` decoding

Two frontend profiles read the `Protocol` extension, so a retirement must keep
both working:

- **RFC 9220 WebSocket** (`src/http3/websocket.rs`, H3 dispatch in
  `src/http3/server.rs`): `Protocol::WEBSOCKET`.
- **RFC 9298 CONNECT-UDP** (`src/http3/connect_udp.rs`, issue #3282):
  `Protocol::CONNECT_UDP`. It also depends on an unregistered token being
  refused at the HEADERS layer with `H3_MESSAGE_ERROR`. Ferrum treats that
  refusal as the fail-closed path for unknown Extended CONNECT protocols. A
  retirement, or an upstream change that starts surfacing unknown `:protocol`
  tokens to applications, must therefore be re-checked against
  `tests/unit/gateway_core/http3_connect_udp_tests.rs` and
  `tests/functional/functional_http3_connect_udp_test.rs`.

## Retirement — when upstream parses tokens case-insensitively

1. **Update the registry floor.** Bump `h3 = "X.Y.Z"` in `Cargo.toml` to the
   release whose `Protocol::from_str` matches ASCII-case-insensitively.
2. **Drop the vendored crate** — but ONLY if patches 003, 004, 005, and 007 have
   also been retired (co-retirement group `h3-all`):
   - Remove the `h3 = { path = "vendor/h3-0.0.9-ferrum-patched" }` line
     from the `[patch.crates-io]` block in `Cargo.toml` and its mirrors in
     `fuzz/Cargo.toml` and `tests/performance/mesh/Cargo.toml`, and
     regenerate the three lockfiles before deleting the vendor copy.
   - `git rm -r vendor/h3-0.0.9-ferrum-patched`.
3. **Keep the Ferrum tests green:**
   `tests/unit/gateway_core/http3_websocket_tests.rs` (including
   `h3_protocol_connect_udp_parses_from_str_case_insensitive` and the
   mixed-case WebSocket case) and the HTTP/3 Extended CONNECT cases in
   `tests/functional/functional_websocket_test.rs`.
4. **Move this directory** to
   `docs/upstream-h3-patches/_retired/002-extended-connect-websocket-protocol/`
   with a `STATUS.md` noting the merge commit and registry version.

## Alternatives considered

- **Take upstream's exact match and drop the patch.** This is the smaller
  vendor diff. But a client sending `:protocol = WebSocket`, which RFC 9110
  §7.8 allows, would get a stream reset on HTTP/3 while the same request
  succeeds on HTTP/2. Rejected: protocol correctness and frontend parity come
  before a one-function vendor delta.
- **Lowercase the token in Ferrum before parsing.** Impossible: h3 parses
  `:protocol` inside the HEADERS decoder and refuses the request before
  Ferrum sees it.
