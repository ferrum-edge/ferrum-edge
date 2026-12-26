//! `ring`'s rustls provider for test fixtures.
//!
//! rustls 0.23.48 deprecated `rustls::crypto::ring::default_provider` (`ring`
//! implements no post-quantum key exchange) and moved `secp384r1` ahead of
//! `X25519` in its default group order. Fixtures that need an independent
//! `ring` peer call [`provider`] instead, so the one deprecated call in the
//! gateway and its own test suites sits here, and every fixture offers groups
//! in the order the gateway's ordinary profile does
//! (`ferrum_edge::fips::ORDINARY_PROFILE_KX_GROUP_ORDER`).
//!
//! The gateway composes its own copy of this provider from public items
//! (`src/fips/ordinary_provider.rs`), and
//! `tests/unit/tls/ring_provider_composition_tests.rs` compares it with this one.
//!
//! The `rustls/ring` dev-dependency makes this available on both crypto
//! profiles; a fixture's provider never reaches a deployment.

/// `ring`'s rustls provider with the ordinary profile's key-exchange order.
pub(crate) fn provider() -> rustls::crypto::CryptoProvider {
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    ferrum_edge::fips::order_kx_groups(
        &mut provider.kx_groups,
        ferrum_edge::fips::ORDINARY_PROFILE_KX_GROUP_ORDER,
    );
    provider
}
