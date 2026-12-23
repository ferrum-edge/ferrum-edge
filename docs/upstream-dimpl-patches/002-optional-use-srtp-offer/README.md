# Patch 002 — dimpl client `use_srtp` offer is optional

> Governance: tracked in [docs/dependency-policy.md](../../dependency-policy.md).
> Any change to `vendor/dimpl-0.6.1-ferrum-patched/` must regenerate the
> drift manifest (`scripts/update_vendor_integrity.sh`).

## Status

| Field | Value |
|---|---|
| Patch ID | `002-optional-use-srtp-offer` |
| Target crate | `dimpl` |
| Target version | 0.6.1, applied after [patch 001](../001-certificate-chain-and-key-zeroization/README.md) |
| Latest upstream audited | 0.9.0 (every client ClientHello still carries `use_srtp`) and the 0.10.0 tag (an empty `srtp_profiles` list omits it), 2026-12-23 |
| State | Applied through `vendor/dimpl-0.6.1-ferrum-patched` and `[patch.crates-io]` |
| Upstream issue / PR | Issue [algesten/dimpl#229](https://github.com/algesten/dimpl/issues/229), PR [algesten/dimpl#232](https://github.com/algesten/dimpl/pull/232) (ours, merged 2026-12-22 as `a4615ba3cb47e11c3807ffe52b58adb614dc1241`, in tag 0.10.0; not on crates.io) |
| Owner | `@jeremyjpj0916` |

Release hold reviewed 2026-12-23 by @jeremyjpj0916; latest stable 0.9.0; expires 2027-01-22.

The fix is merged and tagged in 0.10.0, but crates.io still has 0.9.0, and
[patch 001](../001-certificate-chain-and-key-zeroization/README.md) keeps Ferrum on
a vendored copy anyway.

## Why the patch is required

dimpl is written for WebRTC, so its client adds the RFC 5764 `use_srtp`
extension to every ClientHello: the DTLS 1.2 hello
(`dtls12/message/client_hello.rs`), the auto-sense hybrid hello (`auto.rs`) and
the DTLS 1.3 hello (`dtls13/client.rs`). `Config` has no switch for it.

Ferrum's DTLS clients (`backend_scheme: dtls` origination and the
`udp_logging` DTLS sink) relay ordinary datagrams and never use SRTP keying
material. Against a DTLS server that has no SRTP profiles (issue #7646):

- pion/dtls (checked with v2.2.12, v3.1.16 and v4.0.3) aborts the handshake
  with `insufficient_security`: "client requested SRTP but we have no matching
  profiles";
- wolfSSL 5.7.2 with library defaults (the version in the report; checked with
  Debian 13's `libwolfssl`) does not complete the handshake: the gateway waits
  out its handshake timeout, or the server answers `decode_error`.

pion and wolfSSL are common DTLS stacks for CoAP/IoT, telemetry and game
backends, so `backend_scheme: dtls` could not reach them at all. No gateway-side
workaround exists: the extension is written inside dimpl's ClientHello
serializers.

## Patch boundary

[`dimpl-0.6.1-offer-srtp.patch`](dimpl-0.6.1-offer-srtp.patch) applies on top of
patch 001's tree and:

- adds `ConfigBuilder::offer_srtp(bool)` and `Config::offer_srtp()` (default
  `true`, so the upstream WebRTC behavior is unchanged);
- gates the three `use_srtp` insertions on it. The auto-sense client retains
  its hybrid offer for cookie retries (patch 001's backport of
  algesten/dimpl#184), so the retry omits it too;
- makes a client that did not offer `use_srtp` fail the handshake with
  `Error::SecurityError` when a DTLS 1.2 ServerHello or DTLS 1.3
  EncryptedExtensions selects an SRTP profile anyway (RFC 5246 §7.4.1.4 /
  RFC 8446 §4.2: a server must not send an extension the client did not
  offer), instead of exporting keying material nobody asked for;
- adds the vendored `tests/auto/srtp_offer.rs` regressions.

Servers are unchanged: a dimpl server answers `use_srtp` only when a client
offers it.

Ferrum sets `offer_srtp(false)` through `dtls::dtls_client_config_builder`,
which both DTLS client configurations use (`build_backend_dtls_config` and
`udp_logging`'s sender). Frontend DTLS listeners are servers and are not
affected.

## Interop check

A scratch client on this vendored dimpl (`Dtls::new_auto`, as Ferrum's
backend client uses) was run against local servers with no SRTP profiles,
before and after this patch and patch 001's #184/#163 backport:

| Server | Published 0.6.1 + 001 (before) | + #184/#163 backport only | + patch 002 `offer_srtp(false)` |
|---|---|---|---|
| pion/dtls v2.2.12 | fails (no matching SRTP profiles) | fails (same) | handshake + echo |
| pion/dtls v3.1.16 | `illegal_parameter` (hello changed after HelloVerifyRequest) | `insufficient_security` (no matching SRTP profiles) | handshake + echo |
| pion/dtls v4.0.3 (DTLS 1.3, HelloRetryRequest) | `illegal_parameter` | `insufficient_security` | handshake + echo (DTLS 1.3) |
| pion/dtls v4.0.3 (DTLS 1.2 only) | `illegal_parameter` | `insufficient_security` | handshake + echo |
| wolfSSL 5.7.2, defaults (DTLS 1.2) | timeout | `decode_error` | handshake + echo |
| pion/dtls v3.1.16 **with** an SRTP profile | `illegal_parameter` | handshake + SRTP keying material | handshake + echo, no SRTP |

## Regression coverage

- `vendor/dimpl-0.6.1-ferrum-patched/tests/auto/srtp_offer.rs` (run by the
  `Vendored Patch Regressions` CI job with
  `cargo test --manifest-path vendor/dimpl-0.6.1-ferrum-patched/Cargo.toml --test auto srtp_offer`):
  - `use_srtp_is_offered_by_default`: upstream default preserved for
    `new_auto`, `new_12` and `new_13`;
  - `offer_srtp_false_omits_use_srtp_from_every_client_hello`: no `use_srtp` in
    the first hello of all three constructors, nor in the HelloVerifyRequest
    and HelloRetryRequest cookie retries, which keep the first hello's
    parameters;
  - `offer_srtp_false_rejects_unsolicited_use_srtp_in_server_hello`: a DTLS 1.2
    ServerHello that selects a profile the client never offered fails with
    `SecurityError`, and is accepted under the default configuration;
  - `offer_srtp_false_completes_handshakes_without_keying_material`: auto/1.2,
    auto/1.3 and 1.2/auto handshakes complete with no `KeyingMaterial` output.
  Before the patch every one of these except the default case fails.
- `tests/integration/dtls_integration_tests.rs`
  `test_backend_dtls_client_hello_omits_use_srtp_and_keeps_offer_after_hello_verify_request`
  drives Ferrum's real backend client (`build_backend_dtls_config` +
  `DtlsConnection::connect`) against a scripted UDP peer that answers with a
  HelloVerifyRequest. Neither hello offers `use_srtp`, and the cookie hello
  re-offers the first hello's random and cipher suites (patch 001's #184
  backport).
- `tests/unit/plugins/udp_logging_tests.rs`
  `test_udp_logging_dtls_client_hello_does_not_offer_use_srtp` covers the
  `udp_logging` DTLS sender.

These Ferrum tests guard the behavior independently of the vendor copy and
must keep passing after retirement.

## Retirement

Retire this patch once Ferrum adopts a dimpl release with
[algesten/dimpl#232](https://github.com/algesten/dimpl/pull/232) (0.10.0 or
later), where `srtp_profiles(&[])` makes a client omit `use_srtp`. Switch
`dtls::dtls_client_config_builder` to that API and keep the Ferrum regressions
above. The vendor directory itself retires with patch 001, which needs a
compatible release for its own reasons; until then, this patch is removed from
the vendored copy by reverting its `.patch` and dropping its inventory row and
lifecycle entry. Patch 003 applies on top of this one, so regenerate its
`.patch` at the same time.

## Upstream hand-off

Done: issue [algesten/dimpl#229](https://github.com/algesten/dimpl/issues/229) and PR
[algesten/dimpl#232](https://github.com/algesten/dimpl/pull/232). Upstream accepts an
empty `srtp_profiles` list as "do not offer or accept `use_srtp`" instead of this
patch's `offer_srtp(bool)`. `issue.md` and `pr-description.md` are the drafts
written before filing.
