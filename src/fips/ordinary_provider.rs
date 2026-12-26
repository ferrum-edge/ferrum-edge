//! `ring`'s rustls provider, composed from public items.
//!
//! rustls 0.23.48 deprecated `rustls::crypto::ring::default_provider`, the only
//! ready-made constructor, because `ring` implements no post-quantum key
//! exchange. Only that function is deprecated. `ring`'s cipher suites,
//! key-exchange groups and signing-key loader stay public and supported, so the
//! provider is put together here instead of calling it.
//!
//! Three parts of rustls's own `ring` provider are private there and are
//! restated below:
//!
//! - the random source, over `ring`'s `SystemRandom`;
//! - the key provider, over the public `sign::any_supported_type`;
//! - the table of signature-verification algorithms. rustls builds it from
//!   `rustls-webpki`'s public `ring` algorithms, and so does this module. That
//!   is the only reason `rustls-webpki` is a direct dependency.
//!
//! `tests/unit/tls/ring_provider_composition_tests.rs` compares every part with
//! the deprecated constructor, so a rustls release that changes its `ring`
//! provider fails there instead of drifting apart from this copy.
//!
//! rustls's next major line moves the `ring` provider into a crate of its own.
//! This module is then the one place to change.

use std::sync::Arc;

use rustls::SignatureScheme;
use rustls::crypto::{
    CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom, WebPkiSupportedAlgorithms,
};
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::SigningKey;
use webpki::ring as webpki_algs;
use zeroize::Zeroizing;

/// `ring`'s rustls provider with [`super::ORDINARY_PROFILE_KX_GROUP_ORDER`].
///
/// Ferrum keeps `ring` on purpose: the CPU-selected record-layer backend in
/// [`super::aead_backend`] swaps only the cipher suites of this provider, and
/// the measurements behind that selection (and behind keeping QUIC packet
/// protection on `ring`) were taken against it. The post-quantum hybrid an
/// operator can select comes from AWS-LC instead; see
/// [`super::selectable_kx_group`].
///
/// Also compiled for the crate's inline tests on the `fips` profile, where the
/// dev-dependencies make `ring` available to test fixtures only.
pub(crate) fn ring_provider() -> CryptoProvider {
    let mut provider = CryptoProvider {
        cipher_suites: rustls::crypto::ring::DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: rustls::crypto::ring::DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: SIGNATURE_VERIFICATION_ALGORITHMS,
        secure_random: &Ring,
        key_provider: &Ring,
    };
    super::order_kx_groups(
        &mut provider.kx_groups,
        super::ORDINARY_PROFILE_KX_GROUP_ORDER,
    );
    provider
}

/// `ring`'s random source and private-key loader.
///
/// Both traits answer `fips()` with `false` unless an implementation says
/// otherwise, which is the right answer for `ring`. The type has the name of
/// rustls's own, because tests tell providers apart by its `Debug` output.
#[derive(Debug)]
struct Ring;

impl SecureRandom for Ring {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        use ring::rand::SecureRandom as _;

        ring::rand::SystemRandom::new()
            .fill(buf)
            .map_err(|_| GetRandomFailed)
    }
}

impl KeyProvider for Ring {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        // This call owns the DER, so wipe it once the key is parsed.
        rustls::crypto::ring::sign::any_supported_type(&Zeroizing::new(key_der))
    }
}

/// The signature algorithms rustls's `ring` provider verifies, in its order.
///
/// The order of `mapping` is the preference order a peer sees in the
/// `signature_algorithms` extension. TLS 1.3 uses only the first algorithm of
/// an entry.
static SIGNATURE_VERIFICATION_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        webpki_algs::ECDSA_P256_SHA256,
        webpki_algs::ECDSA_P256_SHA384,
        webpki_algs::ECDSA_P384_SHA256,
        webpki_algs::ECDSA_P384_SHA384,
        webpki_algs::ED25519,
        webpki_algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        webpki_algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        webpki_algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        webpki_algs::RSA_PKCS1_2048_8192_SHA256,
        webpki_algs::RSA_PKCS1_2048_8192_SHA384,
        webpki_algs::RSA_PKCS1_2048_8192_SHA512,
        webpki_algs::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        webpki_algs::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        webpki_algs::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[
                webpki_algs::ECDSA_P384_SHA384,
                webpki_algs::ECDSA_P256_SHA384,
            ],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[
                webpki_algs::ECDSA_P256_SHA256,
                webpki_algs::ECDSA_P384_SHA256,
            ],
        ),
        (SignatureScheme::ED25519, &[webpki_algs::ED25519]),
        (
            SignatureScheme::RSA_PSS_SHA512,
            &[webpki_algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA384,
            &[webpki_algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA256,
            &[webpki_algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA512,
            &[webpki_algs::RSA_PKCS1_2048_8192_SHA512],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA384,
            &[webpki_algs::RSA_PKCS1_2048_8192_SHA384],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA256,
            &[webpki_algs::RSA_PKCS1_2048_8192_SHA256],
        ),
    ],
};
