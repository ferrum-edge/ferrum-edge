### Summary

A dimpl client always adds `use_srtp` (RFC 5764) to its ClientHello: the DTLS
1.2 hello, the auto-sense hybrid hello, and the DTLS 1.3 hello. Since #215 the
profile list is configurable, but `ConfigBuilder::srtp_profiles(&[])` is
rejected with `ConfigError::InvalidSrtpProfiles`, so there is still no way to
not offer it.

### Impact

dimpl is useful outside WebRTC (#15), where a DTLS server usually has no SRTP
profiles. Such servers react badly to an unsolicited `use_srtp` offer:

- pion/dtls (v2.2.12, v3.1.16, v4.0.3) aborts with `insufficient_security`:
  "client requested SRTP but we have no matching profiles";
- wolfSSL 5.7.2 with library defaults does not complete the handshake.

OpenSSL, GnuTLS and mbedTLS ignore the extension, which is probably why this
has not come up.

### Proposal

Let a client omit `use_srtp`: accept `srtp_profiles(&[])` as "do not offer or
accept DTLS-SRTP". With an empty list the client leaves the extension out of
every ClientHello (including cookie retries) and treats a server that selects a
profile anyway as a protocol violation, since a server must not send an
extension the client did not offer. The default (`SrtpProfile::ALL`) is
unchanged.

A Ferrum Edge vendored patch against 0.6.1 does this with a boolean
`ConfigBuilder::offer_srtp(bool)` and is happy to rework it into whichever shape
you prefer.
