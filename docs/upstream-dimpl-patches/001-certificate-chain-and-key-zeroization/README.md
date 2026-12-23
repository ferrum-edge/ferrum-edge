# Patch 001 — dimpl certificate chains and private-key zeroization

## Status

| Field | Value |
|---|---|
| Patch ID | `001-certificate-chain-and-key-zeroization` |
| Target crate | `dimpl` |
| Target version | 0.6.1 |
| Registry checksum | `ef7eed0cf766b110880acdd89a860061dee42ed5f64df0fa43c80203e4f60916` |
| Upstream source commit | [`37bb0fa83f4167420729de5ea71c61852f82e9ed`](https://github.com/algesten/dimpl/commit/37bb0fa83f4167420729de5ea71c61852f82e9ed) |
| License | MIT OR Apache-2.0 (both license files are retained in the vendor directory) |
| Latest upstream audited | 0.9.0 (`b2c7b707106416bb46237cf25b702975015079fc5fa8791232b639bc4619c2de`), re-audited 2026-11-10 with 0.8.0 (`df69b372e2de9011f8c22a58d1b5f5afa1752041bc5c0ae6b8a126aadaea5ed2`), and the 0.10.0 tag (not on crates.io) on 2026-12-23; see [Upstream re-audit](#upstream-re-audit) |
| State | Applied through `vendor/dimpl-0.6.1-ferrum-patched` and `[patch.crates-io]` |
| Upstream issue / PR | Issue [algesten/dimpl#235](https://github.com/algesten/dimpl/issues/235) (certificate chain); key clearing follows after it. No PR yet; governed by the [fork policy](../../dependency-policy.md#deliberate-fork-policy-and-sla) |
| Owner | `@jeremyjpj0916` |

Deliberate fork — re-affirmed 2026-12-23 by @jeremyjpj0916: dimpl 0.9.0 and the 0.10.0 tag still take one local certificate and keep its private key in a plain `Vec<u8>`; the certificate chain is filed as algesten/dimpl#235, and key clearing follows after it.

## Why the patch is required

Published `dimpl` versions through 0.9.0 accept one local DER certificate and
serialize only that certificate in DTLS 1.2 and 1.3. A configured
leaf/intermediate bundle is therefore silently reduced to its leaf before the
dependency sees it, and a peer that trusts only the root cannot build a path.

The published credential type also stores private-key DER in `Vec<u8>`.
Endpoint construction, clone-based configuration caches, auto-negotiation,
protocol fallback, replacement, and shutdown can retain or release ordinary
heap copies without clearing them.

Published 0.6.1 also sends a DTLS 1.3 `CertificateRequest` whose
`certificate_authorities` extension carries a zero-length authorities list.
RFC 8446 §4.2.4 makes the extension optional but requires a non-empty list
(`DistinguishedName authorities<3..2^16-1>`) when it is present, so strict
peers (dimpl 0.8.0+, Chrome/BoringSSL) treat the encrypted flight as malformed
and the required-client-certificate handshake never completes (issue #7000).
Upstream fixed this in
[algesten/dimpl#153](https://github.com/algesten/dimpl/pull/153), first
released in 0.7.0; this copy backports it because the chain and zeroization
changes keep Ferrum on 0.6.1.

Published 0.6.1's auto-sense client (`Dtls::new_auto`, which Ferrum's backend
DTLS client uses) also changes its offer when a server asks for a cookie
(issue #7646). After a HelloVerifyRequest the retried ClientHello carries only
the DTLS 1.2 cipher suites instead of the hybrid hello's DTLS 1.3 + 1.2 list,
which RFC 6347 §4.2.1 forbids. After a HelloRetryRequest it drops the DTLS 1.2
suites and extensions and shrinks `supported_versions`, which RFC 8446 §4.1.2
forbids, and a cookie-only HelloRetryRequest also makes it send a new key
share. pion/dtls v3.1.16 and v4.0.3 reject the changed retry with
`illegal_parameter` ("client hello changed after hello verify request"), so
current pion backends were unreachable even with SRTP configured. Upstream fixed
this in [algesten/dimpl#184](https://github.com/algesten/dimpl/pull/184)
(released in 0.8.0), which relies on
[algesten/dimpl#163](https://github.com/algesten/dimpl/pull/163) (released in
0.7.4) to keep the key share on a cookie-only retry; this copy backports both.

No compatible upstream release provides both full-chain transport and
drop-time key clearing, so a gateway-only wrapper cannot establish either
security boundary: `dimpl` itself owns the fallback credential and wire
serializer.

## Patch boundary

The patch:

- adds a validated `DtlsCertificateChain` containing certificates in
  leaf-first order;
- sends every configured entry in DTLS 1.2 and DTLS 1.3 Certificate messages;
- emits both the existing leaf-only `Output::PeerCert` event and a new complete
  `Output::PeerCertChain` event, preserving leaf fingerprint behavior;
- owns the leaf event bytes so an otherwise valid peer certificate larger than
  the caller's poll buffer cannot trigger a production assertion;
- replaces raw retained key vectors with `DtlsPrivateKey`, whose clones clear
  their live allocations before release;
- converts the key owner before fallible chain validation, so failed
  construction also clears key bytes;
- moves that owner through auto negotiation and DTLS 1.3-to-1.2 fallback
  without creating an unprotected retained copy;
- wraps temporary SEC1-to-PKCS#8 encodings in zeroizing storage and uses
  `pkcs8::SecretDocument` for PEM decoding; and
- rejects incoming certificate lists beyond parser capacity instead of
  panicking;
- backports upstream algesten/dimpl#153 verbatim (except its `CHANGELOG.md`
  line): the DTLS 1.3 `CertificateRequest` omits the optional
  `certificate_authorities` extension instead of sending an empty list,
  keeps the required `signature_algorithms` extension, and leaves
  `require_client_certificate` and Ferrum's certificate verification
  unchanged (dimpl has no configured CA names to advertise, so omission is
  the only valid encoding);
- backports upstream algesten/dimpl#184 (except its `CHANGELOG.md` line,
  adapted to 0.6.1's constructor signatures): `HybridClientHello` keeps its
  cipher suites, extensions and MTU, `Client12::new_from_hybrid` and
  `Client13::new_from_hybrid` retain it until the ServerHello, and a cookie
  retry re-serializes that offer with only the cookie (plus, after a
  HelloRetryRequest that selects a group, the key share) changed. A
  HelloVerifyRequest retry drops `supported_versions` and `key_share`, as
  upstream does. Its `tests/auto_client_retry.rs` is carried as the
  `tests/auto/client_retry.rs` module of the existing `auto` test target;
- backports upstream algesten/dimpl#163's source change (its wolfSSL test is not
  carried): a DTLS 1.3 client keeps its key exchange on a cookie-only
  HelloRetryRequest and generates a new one only when the retry selects a group;
- passes a `DtlsCertificateChain` to `Engine::new` in the inline
  `dtls13::engine` test helper, so the crate's `--lib` test target compiles
  against the constructor signature this patch changed; and
- makes documentation-only corrections to the vendored `README.md` /
  `CLAUDE.md` Sans-IO poll-loop illustrations so they cover every current
  `Output` variant and drain to `Timeout` before acting on `CloseNotify`
  (no protocol or code change).

The zeroization guarantee covers DER byte owners managed by `dimpl`.
After parsing, signing keys are opaque objects owned by the selected
cryptographic provider (`aws-lc-rs` or RustCrypto); their internal scalar
storage follows that provider's secret-memory lifecycle and is not observable
through the deterministic byte-owner hook.

Two ownership boundaries sit outside that guarantee:

- **Protocol close is not destruction.** `Dtls::close()` changes protocol
  state while retaining the endpoint/engine in the `Dtls` value; managed
  DER is cleared when that value is dropped. The shutdown zeroization
  regression below therefore exercises `drop(endpoint)`: its guarantee is
  destruction-time erasure, not immediate erasure on a retained endpoint
  after protocol close. Replacing a whole protected `DtlsPrivateKey` owner
  keeps the guarantee, because the displaced owner is itself dropped.
- **The compatibility raw field is caller-owned once mutated.**
  `DtlsCertificate.private_key` is a public `Vec<u8>`; replacing or
  extracting it releases or moves the previous allocation independently of
  the enclosing value's `Drop`. Callers mutating that raw field must clear
  the displaced bytes themselves, or use the protected `DtlsPrivateKey`
  owner through `DtlsCertificateChain`.

`DtlsCertificateChain::new` performs **structural** validation only
(non-empty chain/certificates/private key, wire-length bounds); it does not
parse the private key with the selected crypto provider. An `Ok` chain
therefore does not by itself establish that endpoint construction succeeds:
certificate-authenticated `Dtls::new_12` / `new_13` / `new_auto` parse the
key through the configured provider's key loader and panic if that parse
fails (the PSK-only `new_auto` delegation does not parse the key). The
vendored rustdoc states this prevalidated-key prerequisite on the chain
constructor and in each constructor's "Panics" section. Ferrum's loader
(`src/dtls/mod.rs`) satisfies the prerequisite: it parses the key with the
build-selected signing provider and with dimpl's key provider before
returning a chain, so no Ferrum loader path reaches the constructor panic.

## Upstream re-audit

Re-audited 2026-11-10 against the retirement trigger (full-chain DTLS 1.2/1.3
transport, peer-chain output, and drop-time key zeroization on every ownership
path) for registry 0.8.0, which Ferrum already resolves as the `strict_dimpl`
dev-dependency (`Cargo.lock` checksum
`df69b372e2de9011f8c22a58d1b5f5afa1752041bc5c0ae6b8a126aadaea5ed2`), and for
0.9.0, the newest upstream tag at the time
(`b2c7b707106416bb46237cf25b702975015079fc5fa8791232b639bc4619c2de`).
Neither meets it, so the fork stays:

- **Chain transport: no.** `DtlsCertificate` is still
  `{ certificate: Vec<u8>, private_key: Vec<u8> }` (`src/lib.rs`), one DER
  certificate. DTLS 1.2 `get_client_certificate` (`src/dtls12/context.rs`)
  pushes exactly one `Asn1Cert`, and the DTLS 1.3
  `handshake_create_certificate` (`src/dtls13/client.rs`, and the server's
  Certificate message) serializes a one-entry `certificate_list`.
- **Key zeroization: no.** The private key is still a plain `Vec<u8>` that
  `#[derive(Clone)]` copies; neither release depends on `zeroize` or clears
  key bytes on drop.
- **Peer-chain output:** both releases parse the peer's whole
  `certificate_list`, but the local-chain and key-clearing gaps above already
  fail the trigger.

Checked again on 2026-12-23 against the 0.10.0 tag, which is not on crates.io.
0.10.0 does depend on `zeroize`: it clears exported `KeyingMaterial` and generated
signing keys on drop. `DtlsCertificate` still holds one certificate and a plain
`Vec<u8>` private key, so the trigger is not met.

Re-audit when a release changes `DtlsCertificate` or the Certificate
serializers.

## Provenance and audit artifacts

`vendor/dimpl-0.6.1-ferrum-patched/` is the complete crates.io 0.6.1 package,
including source, tests, README, changelog, both licenses, and
`.cargo_vcs_info.json`. `dimpl-0.6.1-ferrum.patch` is the unified diff against
the unmodified registry package and also creates Cargo's non-source
`.cargo-ok` cache marker. Applying it, then patch 002's
`dimpl-0.6.1-offer-srtp.patch` and patch 003's
`dimpl-0.6.1-record-handling.patch` reproduces the complete governed vendor
directory. The committed crate-local `Cargo.lock` pins the dependency
graph for the hosted standalone credential-security regression (`cargo test
--manifest-path vendor/dimpl-0.6.1-ferrum-patched/Cargo.toml ...`).
`VENDOR_INTEGRITY.sha256` records the LF-normalized digest of every governed
vendored file, including that lockfile via the
`GOVERNED_VENDOR_LOCKFILES` allowlist in
`tests/integration/vendor_integrity_tests.rs`.

To reproduce the vendored tree without executing project code:

```sh
audit_dir="$(mktemp -d)"
curl -fL --proto '=https' \
  https://static.crates.io/crates/dimpl/dimpl-0.6.1.crate \
  -o "$audit_dir/dimpl-0.6.1.crate"
printf '%s  %s\n' \
  ef7eed0cf766b110880acdd89a860061dee42ed5f64df0fa43c80203e4f60916 \
  "$audit_dir/dimpl-0.6.1.crate" | shasum -a 256 -c -
tar -xzf "$audit_dir/dimpl-0.6.1.crate" -C "$audit_dir"
patch -d "$audit_dir/dimpl-0.6.1" -p1 \
  < docs/upstream-dimpl-patches/001-certificate-chain-and-key-zeroization/dimpl-0.6.1-ferrum.patch
patch -d "$audit_dir/dimpl-0.6.1" -p1 \
  < docs/upstream-dimpl-patches/002-optional-use-srtp-offer/dimpl-0.6.1-offer-srtp.patch
patch -d "$audit_dir/dimpl-0.6.1" -p1 \
  < docs/upstream-dimpl-patches/003-record-handling/dimpl-0.6.1-record-handling.patch
diff -rq "$audit_dir/dimpl-0.6.1" vendor/dimpl-0.6.1-ferrum-patched
```

The path patch is intentionally narrow: only `dimpl` is redirected. Existing
dependency features and Ferrum's public DTLS behavior remain intact.
`deny.toml` needs no source exception because path dependencies are already
covered by the repository's documented vendored-source policy; the crate's
MIT/Apache-2.0 license is already allowed.

## Regression coverage

- `vendor/dimpl-0.6.1-ferrum-patched/tests/auto/credential_security.rs`
  exercises full-chain wire output on explicit DTLS 1.2 and 1.3, plus clone,
  failed-construction, auto/fallback, shutdown zeroization, and valid leaf
  certificates larger than the caller's poll buffer. The shutdown case
  (`dtls13_shutdown_zeroizes_retained_private_key_owner`) calls
  `drop(endpoint)`, so it pins the destruction-time guarantee above; it
  does not claim erasure while a closed endpoint is still retained.
- The `test-hooks` feature invokes a post-zeroization observer while the
  allocation is still live. Tests never inspect freed memory.
- `dtls13::server::tests::certificate_request_omits_empty_certificate_authorities`
  (upstream's #153 regression, run by the `Vendored Patch Regressions` CI job
  — which executes `ci.yml` from `main` through the trusted required-workflows
  ruleset, so the step runs once it is on `main` — with `cargo test --manifest-path vendor/dimpl-0.6.1-ferrum-patched/Cargo.toml --lib certificate_request_omits_empty_certificate_authorities`)
  parses the serialized `CertificateRequest` and fails if a
  `certificate_authorities` extension is emitted. Before the backport it fails
  on `!extension_types.contains(&ExtensionType::CertificateAuthorities)`.
- `tests/integration/dtls_integration_tests.rs`
  `test_frontend_dtls13_client_auth_interoperates_with_strict_certificate_request_parser`
  drives registry dimpl 0.8.0 (the `strict_dimpl` dev-dependency, which
  rejects an empty authorities list with `LengthValue`) as an independent
  DTLS 1.3 client against Ferrum's real mTLS listener and client-CA verifier.
  A certificate from the trusted CA must complete the handshake and
  round-trip application data. Before the backport it never connects. A
  certificate from an untrusted CA and an empty client `Certificate` (which
  dimpl completes the handshake on, leaving Ferrum's verified-certificate gate
  to refuse it) must each reach the certificate stage, which the strict
  client's `Connected` proves, and still never be delivered through
  `accept()` or relayed. The vendored client tolerates the empty list, so the
  vendored-client tests cannot catch this regression on their own.
- `vendor/dimpl-0.6.1-ferrum-patched/tests/auto/client_retry.rs` (upstream's
  #184 regression, run by the `Vendored Patch Regressions` CI job with
  `cargo test --manifest-path vendor/dimpl-0.6.1-ferrum-patched/Cargo.toml --test auto client_retry`)
  feeds a crafted HelloVerifyRequest and HelloRetryRequest (cookie-only and
  group-selecting) to `new_auto`, `new_12` and `new_13` clients and requires
  the retry to keep the first hello's version, random, session ID, cipher
  suites and compression, and (after a HelloRetryRequest) every extension
  except cookie, padding and a requested key share. Before the backport the
  `new_auto` cases fail on the changed cipher-suite list.
- `tests/integration/dtls_integration_tests.rs`
  `test_backend_dtls_client_hello_omits_use_srtp_and_keeps_offer_after_hello_verify_request`
  checks the same HelloVerifyRequest property through Ferrum's real backend
  client (and patch 002's `use_srtp` omission).
- `tests/integration/dtls_integration_tests.rs` configures
  root → intermediate → leaf, trusts only the root, and completes a real
  Ferrum handshake because the intermediate is transmitted.
- Loader coverage pins configured ordering and leaf/private-key validation.
- UDP logging continues to use the same shared loader and cached chain owner.

## Retirement

Retire the vendor copy only after a compatible upstream release:

1. accepts and transmits complete local chains in DTLS 1.2, DTLS 1.3, and
   auto/fallback paths;
2. exposes the peer chain without changing existing leaf fingerprint
   semantics;
3. clears every dependency-retained private-key byte copy on failed
   construction, clone drop, fallback, replacement of a protected owner,
   and drop of the endpoint (protocol `close()` alone, which retains the
   endpoint, is not required to erase it); and
4. preserves Ferrum's supported ECDSA P-256/P-384 and constructor APIs.

Any such release already contains the #153 `CertificateRequest` fix (0.7.0
and later), the #163 key-share fix (0.7.4 and later) and the #184 retry fix
(0.8.0 and later), so the backports add no retirement condition of their own.
Patch 002 (`use_srtp` offer) shares this vendor directory and has its own
retirement condition; see
[its README](../002-optional-use-srtp-offer/README.md). Patch 003 (record
handling) shares it too and retires together with this patch; see
[its README](../003-record-handling/README.md).

Then remove the `[patch.crates-io]` rows (root `Cargo.toml`, `fuzz/Cargo.toml`
and `tests/performance/mesh/Cargo.toml`), regenerate the three lockfiles while
the vendor copy still exists, then remove the vendor directory, its
`vendor/VENDOR_INTEGRITY.sha256` entries and `GOVERNED_VENDOR_LOCKFILES`
allowlist entry, the dimpl `Vendored Patch Regressions` CI steps, the inventory rows in
`docs/dependency-policy.md`, and the entries in
`docs/vendored-patch-lifecycle.json`. Keep the Ferrum interoperability tests
against the upstream release.

## Upstream hand-off

The certificate chain is filed as
[algesten/dimpl#235](https://github.com/algesten/dimpl/issues/235). Key clearing
is proposed after it; `issue.md` and `pr-description.md` are the drafts for both
halves. When more upstream work is filed, record its links here, in
`docs/dependency-policy.md`, and in `docs/vendored-patch-lifecycle.json`.
