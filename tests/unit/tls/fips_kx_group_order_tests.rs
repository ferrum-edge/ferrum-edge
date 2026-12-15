//! Key-exchange group order of the base rustls provider on both profiles
//! (issue #8063).
//!
//! rustls 0.23.48 reordered the default groups of both of its providers:
//! `ring` moved `secp384r1` ahead of `X25519`, and AWS-LC put
//! `X25519MLKEM768` first and `secp384r1` ahead of `secp256r1`. The first
//! group a provider lists is the key share every ClientHello built straight
//! from it carries, so a dependency patch silently changed the handshake.
//! `ferrum_edge::fips` pins the order instead. These tests spell the expected
//! order out literally, so the next rustls bump (or an edit to the pinned
//! constants) has to be made on purpose.
//!
//! The module name starts with `fips_` on purpose: the FIPS Build & Test lane
//! runs the unit binary with the `tls::fips_` filter, so the FIPS-profile case
//! below runs there, on the build it describes.

use ferrum_edge::fips;
use rustls::NamedGroup;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};

fn names(provider: &CryptoProvider) -> Vec<NamedGroup> {
    provider
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect()
}

#[test]
fn the_pinned_orders_are_the_ones_shipped_through_rustls_0_23_47() {
    assert_eq!(
        fips::ORDINARY_PROFILE_KX_GROUP_ORDER,
        [
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1
        ]
    );
    assert_eq!(
        fips::FIPS_PROFILE_KX_GROUP_ORDER,
        [
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
            NamedGroup::X25519MLKEM768
        ]
    );
}

#[cfg(not(feature = "fips"))]
#[test]
fn the_ordinary_base_provider_leads_with_x25519_on_every_record_layer_backend() {
    use ferrum_edge::fips::aead_backend::{self, AeadBackend};

    let expected = [
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
    ];
    assert_eq!(names(&fips::base_crypto_provider()), expected);
    for backend in [AeadBackend::Ring, AeadBackend::AwsLc] {
        let provider = aead_backend::crypto_provider_with_backend(backend)
            .expect("the ordinary build links both record-layer backends");
        assert_eq!(names(&provider), expected, "{backend:?}");
    }
}

#[cfg(feature = "fips")]
#[test]
fn the_fips_base_provider_leads_with_the_approved_classical_groups() {
    use ferrum_edge::fips::aead_backend::{self, AeadBackend};

    let providers = [
        fips::base_crypto_provider(),
        aead_backend::crypto_provider_with_backend(AeadBackend::AwsLcFips)
            .expect("the fips build links the AWS-LC FIPS module"),
    ];
    for provider in &providers {
        let names = names(provider);
        // The module decides the set (it drops X25519, which is not an
        // approved scheme); the pin decides only the order. The classical
        // approved groups lead, and nothing outside the pinned list is offered
        // until someone decides to offer it.
        assert_eq!(
            names[..2],
            [NamedGroup::secp256r1, NamedGroup::secp384r1],
            "{names:?}"
        );
        let pinned: Vec<NamedGroup> = fips::FIPS_PROFILE_KX_GROUP_ORDER
            .iter()
            .copied()
            .filter(|name| names.contains(name))
            .collect();
        assert_eq!(names, pinned);
        assert!(provider.kx_groups.iter().all(|group| group.fips()));
    }
}

#[test]
fn the_ring_test_fixture_offers_the_ordinary_profile_order() {
    // Fixtures stand in for the gateway's ordinary-profile peers, so they must
    // not drift onto rustls's new `ring` default order.
    assert_eq!(
        names(&crate::ring_provider::provider()),
        fips::ORDINARY_PROFILE_KX_GROUP_ORDER
    );
}

#[test]
fn ordering_only_reorders_and_keeps_unnamed_groups_in_place() {
    use rustls::crypto::ring::kx_group;

    let mut groups: Vec<&'static dyn SupportedKxGroup> =
        vec![kx_group::SECP384R1, kx_group::SECP256R1, kx_group::X25519];

    // A preference naming a group the provider lacks adds nothing.
    fips::order_kx_groups(
        &mut groups,
        &[NamedGroup::X25519MLKEM768, NamedGroup::X25519],
    );
    let names: Vec<NamedGroup> = groups.iter().map(|group| group.name()).collect();
    assert_eq!(
        names,
        [
            NamedGroup::X25519,
            // Not named: they follow, in the order the provider had them.
            NamedGroup::secp384r1,
            NamedGroup::secp256r1,
        ]
    );

    fips::order_kx_groups(&mut groups, fips::ORDINARY_PROFILE_KX_GROUP_ORDER);
    let names: Vec<NamedGroup> = groups.iter().map(|group| group.name()).collect();
    assert_eq!(names, fips::ORDINARY_PROFILE_KX_GROUP_ORDER);
}
