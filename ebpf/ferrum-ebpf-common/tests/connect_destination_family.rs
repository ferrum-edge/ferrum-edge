//! How the connect hooks classify a destination address before they consult the
//! capture ranges, and which loopback address a captured connection goes to.

use std::net::{Ipv4Addr, Ipv6Addr};

use ferrum_ebpf_common::{
    captured_connect6_loopback_nbo, ipv4_mapped_nbo, is_ipv4_loopback_nbo, is_ipv6_loopback_nbo,
    IPV4_LOOPBACK_NBO, IPV6_LOOPBACK_NBO,
};

/// An address as the kernel stores it in `bpf_sock_addr.user_ip4`.
fn user_ip4(address: &str) -> u32 {
    u32::from_ne_bytes(address.parse::<Ipv4Addr>().unwrap().octets())
}

/// An address as the kernel stores it in `bpf_sock_addr.user_ip6`.
fn user_ip6(address: &str) -> [u32; 4] {
    let octets = address.parse::<Ipv6Addr>().unwrap().octets();
    std::array::from_fn(|word| {
        u32::from_ne_bytes(octets[word * 4..word * 4 + 4].try_into().unwrap())
    })
}

#[test]
fn an_ipv4_mapped_destination_yields_the_ipv4_peer() {
    assert_eq!(
        ipv4_mapped_nbo(user_ip6("::ffff:10.1.2.3")),
        Some(user_ip4("10.1.2.3"))
    );
    assert_eq!(ipv4_mapped_nbo(user_ip6("::ffff:0.0.0.0")), Some(0));
}

#[test]
fn a_native_ipv6_destination_is_not_an_ipv4_peer() {
    for address in [
        "::",
        "::1",
        "::10.1.2.3",
        "::fffe:10.1.2.3",
        "::1:ffff:a01:203",
        "1::ffff:a01:203",
        "64:ff9b::a01:203",
        "2001:db8::1",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ] {
        assert_eq!(ipv4_mapped_nbo(user_ip6(address)), None, "{address}");
    }
}

#[test]
fn a_captured_ipv4_peer_goes_to_the_ipv4_listener_except_for_a_node_waypoint() {
    let mapped = user_ip6("::ffff:10.1.2.3");
    let native = user_ip6("2001:db8::1");
    assert_eq!(
        captured_connect6_loopback_nbo(mapped, false),
        user_ip6("::ffff:127.0.0.1")
    );
    for (destination, node_waypoint) in [(mapped, true), (native, false), (native, true)] {
        assert_eq!(
            captured_connect6_loopback_nbo(destination, node_waypoint),
            IPV6_LOOPBACK_NBO
        );
    }
}

#[test]
fn loopback_destinations_are_recognized_in_every_form() {
    assert!(is_ipv4_loopback_nbo(IPV4_LOOPBACK_NBO));
    assert!(is_ipv4_loopback_nbo(user_ip4("127.0.0.1")));
    assert!(is_ipv4_loopback_nbo(user_ip4("127.255.255.254")));
    assert!(is_ipv6_loopback_nbo(IPV6_LOOPBACK_NBO));
    assert!(is_ipv6_loopback_nbo(user_ip6("::1")));
    assert!(is_ipv6_loopback_nbo(user_ip6("::ffff:127.0.0.1")));
}

#[test]
fn other_destinations_are_not_loopback() {
    for address in ["0.0.0.0", "10.0.0.127", "126.255.255.255", "128.0.0.1"] {
        assert!(!is_ipv4_loopback_nbo(user_ip4(address)), "{address}");
    }
    for address in [
        "::",
        "::2",
        "::ffff:10.0.0.127",
        "1::1",
        "0:0:1::1",
        "2001:db8::1",
        "fe80::1",
        "fd00::7f00:1",
    ] {
        assert!(!is_ipv6_loopback_nbo(user_ip6(address)), "{address}");
    }
}
