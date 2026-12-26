//! The ordinary profile's base provider is composed from public `ring`,
//! `rustls` and `rustls-webpki` items (`src/fips/ordinary_provider.rs`),
//! because rustls 0.23.48 deprecated `rustls::crypto::ring::default_provider`
//! (issue #8097).
//!
//! These tests compare every part with the deprecated constructor, which
//! `tests/support/ring_provider.rs` still calls. When a rustls release changes
//! its `ring` provider, decide whether Ferrum follows and update the
//! composition.

use ferrum_edge::fips::aead_backend::{self, AeadBackend};
use rustls::SignatureScheme;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, SignatureVerificationAlgorithm};

fn composed() -> CryptoProvider {
    aead_backend::crypto_provider_with_backend(AeadBackend::Ring)
        .expect("the ordinary build links ring")
}

fn deprecated() -> CryptoProvider {
    crate::ring_provider::provider()
}

/// One verification algorithm: its two identifiers, and the `Debug` output
/// that names the `ring` algorithm and its parameters.
fn algorithm(alg: &dyn SignatureVerificationAlgorithm) -> (Vec<u8>, Vec<u8>, bool, String) {
    (
        alg.public_key_alg_id().as_ref().to_vec(),
        alg.signature_alg_id().as_ref().to_vec(),
        alg.fips(),
        format!("{alg:?}"),
    )
}

#[test]
fn cipher_suites_match_in_order() {
    let ids = |provider: &CryptoProvider| {
        provider
            .cipher_suites
            .iter()
            .map(|suite| (suite.suite(), suite.fips()))
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&composed()), ids(&deprecated()));
}

#[test]
fn key_exchange_groups_match_in_the_pinned_order() {
    let groups = |provider: &CryptoProvider| {
        provider
            .kx_groups
            .iter()
            .map(|group| (group.name(), group.fips()))
            .collect::<Vec<_>>()
    };
    // The fixture applies the same pinned order, so this also fails when rustls
    // adds a group to its `ring` provider or drops one.
    assert_eq!(groups(&composed()), groups(&deprecated()));
}

#[test]
fn signature_verification_algorithms_match_in_order() {
    let (composed, deprecated) = (composed(), deprecated());
    let composed = &composed.signature_verification_algorithms;
    let deprecated = &deprecated.signature_verification_algorithms;

    let all = |algs: &[&'static dyn SignatureVerificationAlgorithm]| {
        algs.iter().map(|alg| algorithm(*alg)).collect::<Vec<_>>()
    };
    assert_eq!(all(composed.all), all(deprecated.all));

    assert_eq!(
        composed.supported_schemes(),
        deprecated.supported_schemes(),
        "the scheme order is what a peer sees in signature_algorithms"
    );
    for ((scheme, ours), (_, theirs)) in composed.mapping.iter().zip(deprecated.mapping) {
        assert_eq!(all(ours), all(theirs), "{scheme:?}");
    }
}

#[test]
fn no_part_claims_fips_approval() {
    let (composed, deprecated) = (composed(), deprecated());
    assert_eq!(composed.fips(), deprecated.fips());
    assert_eq!(
        composed.secure_random.fips(),
        deprecated.secure_random.fips()
    );
    assert_eq!(composed.key_provider.fips(), deprecated.key_provider.fips());
    assert_eq!(
        composed.signature_verification_algorithms.fips(),
        deprecated.signature_verification_algorithms.fips()
    );
    assert!(!composed.fips());
}

#[test]
fn the_random_source_fills_the_whole_buffer() {
    let provider = composed();
    let (mut first, mut second) = ([0_u8; 64], [0_u8; 64]);
    provider
        .secure_random
        .fill(&mut first)
        .expect("system randomness");
    provider
        .secure_random
        .fill(&mut second)
        .expect("system randomness");
    assert_ne!(first, second);
    // Each half is non-zero with probability 1 - 2^-256.
    assert_ne!(first[..32], [0_u8; 32]);
    assert_ne!(first[32..], [0_u8; 32]);
}

#[test]
fn the_key_provider_loads_the_same_keys_and_picks_the_same_schemes() {
    let offers = [
        SignatureScheme::RSA_PSS_SHA512,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PKCS1_SHA512,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::ED25519,
    ];
    for (name, alg) in [
        ("RSA", &rcgen::PKCS_RSA_SHA256),
        ("P-256", &rcgen::PKCS_ECDSA_P256_SHA256),
        ("P-384", &rcgen::PKCS_ECDSA_P384_SHA384),
        ("Ed25519", &rcgen::PKCS_ED25519),
    ] {
        let der = rcgen::KeyPair::generate_for(alg)
            .expect("generate a test key")
            .serialize_der();
        let load = |provider: CryptoProvider| {
            provider
                .key_provider
                .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.clone())))
                .unwrap_or_else(|error| panic!("{name}: {error}"))
        };
        let (ours, theirs) = (load(composed()), load(deprecated()));
        assert_eq!(ours.algorithm(), theirs.algorithm(), "{name}");
        assert_eq!(ours.public_key(), theirs.public_key(), "{name}");
        // Offered alone and all together: the same support and preference.
        for offered in offers.chunks(1).chain([&offers[..]]) {
            let scheme = |key: &dyn rustls::sign::SigningKey| {
                key.choose_scheme(offered).map(|signer| signer.scheme())
            };
            assert_eq!(scheme(&*ours), scheme(&*theirs), "{name} {offered:?}");
        }
    }
}

#[test]
fn an_unusable_private_key_is_refused_with_the_same_error() {
    let load = |provider: CryptoProvider| {
        provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(vec![0; 16])))
            .expect_err("16 zero bytes are no key")
    };
    assert_eq!(load(composed()), load(deprecated()));
}
