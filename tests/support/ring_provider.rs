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

/// Assert that two signature-verification tables hold the same algorithms in
/// the same order.
///
/// Compares contents, not addresses: the gateway restates the table that
/// rustls keeps private, so the two are never the same object. An algorithm is
/// compared by its two identifiers and its `Debug` output, which names the
/// `ring` algorithm and its parameters.
pub(crate) fn assert_same_signature_algorithms(
    left: &rustls::crypto::WebPkiSupportedAlgorithms,
    right: &rustls::crypto::WebPkiSupportedAlgorithms,
) {
    use rustls::pki_types::SignatureVerificationAlgorithm;

    let contents = |algorithms: &[&'static dyn SignatureVerificationAlgorithm]| {
        algorithms
            .iter()
            .map(|algorithm| {
                (
                    algorithm.public_key_alg_id().as_ref().to_vec(),
                    algorithm.signature_alg_id().as_ref().to_vec(),
                    algorithm.fips(),
                    format!("{algorithm:?}"),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(contents(left.all), contents(right.all));
    assert_eq!(
        left.supported_schemes(),
        right.supported_schemes(),
        "the scheme order is what a peer sees in signature_algorithms"
    );
    for ((scheme, left), (_, right)) in left.mapping.iter().zip(right.mapping) {
        assert_eq!(contents(left), contents(right), "{scheme:?}");
    }
}
