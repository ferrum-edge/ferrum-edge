## Summary

Allow a client to not offer DTLS-SRTP. `ConfigBuilder::srtp_profiles(&[])` is
accepted and means "do not offer or accept `use_srtp`".

- The DTLS 1.2, hybrid (auto-sense) and DTLS 1.3 ClientHellos omit `use_srtp`
  when the configured list is empty. The hybrid offer retained for cookie
  retries (#184) follows automatically.
- A client that did not offer `use_srtp` fails the handshake when a ServerHello
  (DTLS 1.2) or EncryptedExtensions (DTLS 1.3) selects a profile anyway.
- Servers keep answering `use_srtp` only when a client offers it.
- The default is unchanged (`SrtpProfile::ALL`).

## Why

Non-WebRTC DTLS servers usually have no SRTP profiles. pion/dtls aborts the
handshake on an unsolicited offer, and wolfSSL with library defaults does not
complete it (see the issue).

## Tests

`tests/auto/srtp_offer.rs`: the default still offers `use_srtp`; with an empty
list no ClientHello of `new_auto`, `new_12` or `new_13` carries it, including
HelloVerifyRequest and HelloRetryRequest retries; an unsolicited server
selection fails with `SecurityError`; auto/1.2/1.3 handshakes complete without
`KeyingMaterial`.
