# h3: refuse repeated pseudo-headers, late pseudo-headers, and repeated `host`

> Governance: tracked in [docs/dependency-policy.md](../../dependency-policy.md).
> Any change to `vendor/h3-0.0.8-ferrum-patched/` must regenerate the drift
> manifest (`scripts/update_vendor_integrity.sh`).

## Status

Backport of upstream PR [hyperium/h3#395](https://github.com/hyperium/h3/pull/395)
("fix: reject duplicate pseudo headers", merge commit
`84856726b074ce7711b8c2c610bfdecf22a22e55`) together with the
pseudo-header-ordering check from upstream
[hyperium/h3#359](https://github.com/hyperium/h3/pull/359) (commit
`1f3d5295833ad454343f25d55633fb6bee1027b2`). Both shipped in h3
[v0.0.9](https://github.com/hyperium/h3/releases/tag/h3-v0.0.9).
Owner: Ferrum Edge maintainers.

Release hold reviewed 2026-12-14 by Ferrum Edge maintainers; latest stable 0.0.9; expires 2027-01-13.

Ferrum issue: [#7679](https://github.com/ferrum-edge/ferrum-edge/issues/7679).

## The problem

RFC 9114 §4.3 says a request whose header section repeats a pseudo-header, or
carries a pseudo-header after a regular field, is malformed, and §4.1.2 says
an intermediary must not forward a malformed request: it is a stream error of
type `H3_MESSAGE_ERROR`.

In h3 0.0.8 (`src/proto/headers.rs`, `impl TryFrom<Vec<HeaderField>> for
Header`), each pseudo-header simply overwrote the previous value
(`pseudo.path = Some(p)`), and a pseudo-header after a regular field was
accepted. `Header::request` and `Header::into_request_parts` read only the first
`host` field (`fields.get("host")`), so a second, different `host` was never
compared with `:authority`. The HTTP/3 frontend therefore forwarded requests the
HTTP/2 frontend refuses (the `h2` crate rejects the same cases).

## Patch

Apply [the complete ordered stack](../README.md) for reproducible vendor source.

The unified diff is
[`h3-reject-malformed-pseudo-header-sections.patch`](h3-reject-malformed-pseudo-header-sections.patch),
taken against the published h3 0.0.8 crate with patches 001 to 005 applied. It
touches only `src/proto/headers.rs`:

- `TryFrom<Vec<HeaderField>> for Header` records whether a regular field has
  been seen and refuses any later pseudo-header with
  `HeaderError::PseudoAfterRegularField`; each pseudo-header goes through
  `set_pseudo`, which refuses a second occurrence with
  `HeaderError::DuplicatePseudoHeader(name)`.
- `Header::request` and `Header::into_request_parts` read `host` through
  `single_host`, which refuses more than one `host` field with
  `HeaderError::DuplicateHost`.
- Four unit tests: `rejects_duplicate_pseudo_headers`,
  `rejects_duplicate_host_in_requests`, `rejects_undefined_pseudo_header`, and
  `rejects_pseudo_header_after_regular_header`.

The server already maps every `HeaderError` from a request header section to
`H3_MESSAGE_ERROR` (`server/request.rs`), so the request is refused before
Ferrum sees it. A trailer section goes through the same `TryFrom`
(`decode_trailers`), so a repeated or misplaced pseudo-header there now fails
`recv_trailers` with `H3_MESSAGE_ERROR` too; Ferrum classifies that as a
malformed upload and resets the response with `H3_MESSAGE_ERROR` where it
writes no response head. Hot-path cost: one boolean and one `Option::is_some` check per
header field.

Content-Length against DATA (the other half of #7679) is not in h3, upstream
or here: Ferrum checks it in its own request-body readers (see
[`docs/http3.md`](../../http3.md)).

## Regression coverage

- `vendor/h3-0.0.8-ferrum-patched` `--lib headers` unit tests (run by the
  `test-vendor-patches` CI job).
- `tests/functional/functional_h3_malformed_request_test.rs::h3_malformed_header_sections_are_refused_before_the_backend`
  sends each malformed header section with a raw HTTP/3 client and requires an
  `H3_MESSAGE_ERROR` reset and no backend request.

## Retirement

Retire when the vendored h3 0.0.8 patch stack (patches 001–005) is rebased onto
h3 >= 0.0.9, which ships both upstream changes, or with the vendored h3 crate as
a whole (co-retirement group `h3-all`).
