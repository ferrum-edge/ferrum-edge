//! Unit tests for inbound PROXY protocol v1 (text) and v2 (binary) parsing.
//!
//! These tests drive the production reader, `read_proxy_header_accepting_tcp`,
//! over a loopback `TcpStream` pair: the client writes the header bytes and
//! shuts down its write half, and the accepted side is parsed exactly as a
//! listener parses it.

use ferrum_edge::proxy::proxy_protocol::{
    AcceptedProxyVersions, ProxyProtocolError, ProxyProtocolResult, apply_proxy_result,
    read_proxy_header_accepting_tcp, v1_line_end,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

// Helper: deliver raw bytes over loopback TCP and parse them with every
// version accepted.
async fn parse_bytes(data: &[u8]) -> Result<ProxyProtocolResult, ProxyProtocolError> {
    parse_accepting(data, AcceptedProxyVersions::Any).await.0
}

// ── PROXY v1 happy paths ──────────────────────────────────────────────────────

#[tokio::test]
async fn v1_tcp4_happy_path() {
    let header = b"PROXY TCP4 192.168.1.50 192.168.1.1 12345 80\r\n";
    let result = parse_bytes(header).await.expect("parse should succeed");
    match result {
        ProxyProtocolResult::Forwarded { src, dst } => {
            assert_eq!(src.ip(), IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)));
            assert_eq!(src.port(), 12345);
            assert_eq!(dst.ip(), IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
            assert_eq!(dst.port(), 80);
        }
        _ => panic!("expected Forwarded, got NoAddress"),
    }
}

#[tokio::test]
async fn v1_tcp6_happy_path() {
    let header = b"PROXY TCP6 2001:db8::1 2001:db8::2 50000 443\r\n";
    let result = parse_bytes(header).await.expect("parse should succeed");
    match result {
        ProxyProtocolResult::Forwarded { src, dst } => {
            assert_eq!(src.port(), 50000);
            assert_eq!(dst.port(), 443);
            // Just verify they are IPv6
            assert!(matches!(src.ip(), IpAddr::V6(_)));
            assert!(matches!(dst.ip(), IpAddr::V6(_)));
        }
        _ => panic!("expected Forwarded, got NoAddress"),
    }
}

#[tokio::test]
async fn v1_unknown_family_returns_no_address() {
    // Per spec, UNKNOWN means keep socket peer.
    let header = b"PROXY UNKNOWN some garbage here\r\n";
    let result = parse_bytes(header).await.expect("parse should succeed");
    assert!(matches!(result, ProxyProtocolResult::NoAddress));
}

#[tokio::test]
async fn v1_unknown_without_extra_fields() {
    let header = b"PROXY UNKNOWN\r\n";
    let result = parse_bytes(header).await.expect("parse should succeed");
    assert!(matches!(result, ProxyProtocolResult::NoAddress));
}

// ── PROXY v1 error paths ──────────────────────────────────────────────────────

#[tokio::test]
async fn v1_malformed_family() {
    let header = b"PROXY UDP4 1.2.3.4 5.6.7.8 100 200\r\n";
    let err = parse_bytes(header).await.expect_err("should fail");
    assert!(matches!(err, ProxyProtocolError::Malformed(_)));
}

#[tokio::test]
async fn v1_bad_ip_address() {
    let header = b"PROXY TCP4 not-an-ip 5.6.7.8 100 200\r\n";
    let err = parse_bytes(header).await.expect_err("should fail");
    assert!(matches!(err, ProxyProtocolError::Malformed(_)));
}

#[tokio::test]
async fn v1_bad_port() {
    let header = b"PROXY TCP4 1.2.3.4 5.6.7.8 not-a-port 200\r\n";
    let err = parse_bytes(header).await.expect_err("should fail");
    assert!(matches!(err, ProxyProtocolError::Malformed(_)));
}

#[tokio::test]
async fn v1_tcp4_with_ipv6_src_fails() {
    // Family mismatch: TCP4 header with an IPv6 address.
    let header = b"PROXY TCP4 2001:db8::1 5.6.7.8 100 200\r\n";
    let err = parse_bytes(header).await.expect_err("should fail");
    assert!(matches!(err, ProxyProtocolError::Malformed(_)));
}

#[tokio::test]
async fn v1_missing_dst_port() {
    let header = b"PROXY TCP4 1.2.3.4 5.6.7.8 100\r\n";
    let err = parse_bytes(header).await.expect_err("should fail");
    assert!(matches!(err, ProxyProtocolError::Malformed(_)));
}

#[tokio::test]
async fn v1_too_long_rejected() {
    // Build a header > 107 bytes before CRLF.
    let long_src = "1.2.3.4";
    let long_dst = "5.6.7.8";
    // Pad protocol field with spaces to exceed the limit.
    let mut header = format!("PROXY TCP4 {long_src} {long_dst} 100 200");
    while header.len() < 110 {
        header.push(' ');
    }
    header.push_str("\r\n");
    let err = parse_bytes(header.as_bytes())
        .await
        .expect_err("should fail");
    assert!(matches!(err, ProxyProtocolError::V1TooLong));
}

/// The spec's line has exactly one space between fields and ends after the
/// destination port; "any sequence which does not exactly match the protocol
/// must be discarded and cause the receiver to abort the connection".
#[tokio::test]
async fn v1_address_line_must_match_the_spec_exactly() {
    for line in [
        // Separators
        "PROXY  TCP4 1.2.3.4 5.6.7.8 100 200",
        "PROXY TCP4  1.2.3.4 5.6.7.8 100 200",
        "PROXY TCP4 1.2.3.4  5.6.7.8 100 200",
        "PROXY TCP4 1.2.3.4 5.6.7.8  100 200",
        "PROXY TCP4 1.2.3.4 5.6.7.8 100  200",
        "PROXY TCP4\t1.2.3.4 5.6.7.8 100 200",
        "PROXY TCP4 1.2.3.4\t5.6.7.8 100 200",
        "PROXY TCP4 1.2.3.4 5.6.7.8\t100 200",
        "PROXY TCP4 1.2.3.4 5.6.7.8 100\t200",
        "PROXY TCP6 2001:db8::1  2001:db8::2 100 200",
        // Anything after the last field, including a lone CR or LF
        "PROXY TCP4 1.2.3.4 5.6.7.8 100 200 ",
        "PROXY TCP4 1.2.3.4 5.6.7.8 100 200\r",
        "PROXY TCP4 1.2.3.4 5.6.7.8 100 200\n",
        "PROXY TCP4 1.2.3.4 5.6.7.8 100 200 300",
        "PROXY TCP6 2001:db8::1 2001:db8::2 100 200 300",
        // Ports are digits
        "PROXY TCP4 1.2.3.4 5.6.7.8 +100 200",
        "PROXY TCP4 1.2.3.4 5.6.7.8 100 +200",
    ] {
        let result = parse_bytes(format!("{line}\r\n").as_bytes()).await;
        assert!(
            matches!(result, Err(ProxyProtocolError::Malformed(_))),
            "{line:?} gave {result:?}"
        );
    }
}

/// What must keep working: HAProxy and nginx read a zero-padded port, HAProxy
/// sends an IPv4 client of an IPv6 listener in dotted IPv4-mapped form, and for
/// `UNKNOWN` "the receiver must ignore anything presented before the CRLF".
#[tokio::test]
async fn v1_forms_that_other_proxies_send_or_read_stay_accepted() {
    for (line, expected_src, expected_dst) in [
        (
            "PROXY TCP4 1.2.3.4 5.6.7.8 00100 0",
            "1.2.3.4:100",
            "5.6.7.8:0",
        ),
        (
            "PROXY TCP6 ::ffff:192.0.2.1 2001:db8::2 100 65535",
            "[::ffff:192.0.2.1]:100",
            "[2001:db8::2]:65535",
        ),
    ] {
        match parse_bytes(format!("{line}\r\n").as_bytes()).await {
            Ok(ProxyProtocolResult::Forwarded { src, dst }) => {
                assert_eq!(src, expected_src.parse().unwrap(), "{line:?}");
                assert_eq!(dst, expected_dst.parse().unwrap(), "{line:?}");
            }
            other => panic!("{line:?} gave {other:?}"),
        }
    }
    for line in [
        "PROXY UNKNOWN ",
        "PROXY UNKNOWN\t1.2.3.4",
        "PROXY UNKNOWN  1.2.3.4   5.6.7.8 +1 2 3 4",
        "PROXY UNKNOWN ffff::1 ffff::2 65535 65535",
    ] {
        let result = parse_bytes(format!("{line}\r\n").as_bytes()).await;
        assert!(
            matches!(result, Ok(ProxyProtocolResult::NoAddress)),
            "{line:?} gave {result:?}"
        );
    }
    // Before the keyword it is exactly one space, as for the other protocols.
    for line in ["PROXY  UNKNOWN", "PROXY UNKNOWNS"] {
        let result = parse_bytes(format!("{line}\r\n").as_bytes()).await;
        assert!(
            matches!(result, Err(ProxyProtocolError::Malformed(_))),
            "{line:?} gave {result:?}"
        );
    }
}

#[tokio::test]
async fn invalid_signature_rejected() {
    let header = b"HTTP/1.1 200 OK\r\n";
    let err = parse_bytes(header).await.expect_err("should fail");
    assert!(matches!(err, ProxyProtocolError::InvalidSignature));
}

#[tokio::test]
async fn truncated_header_returns_io_error() {
    // Only 3 bytes — even the prefix is incomplete.
    let err = parse_bytes(b"PRO").await.expect_err("should fail");
    assert!(matches!(err, ProxyProtocolError::Io(_)));
}

// ── PROXY v2 happy paths ──────────────────────────────────────────────────────

fn v2_header_tcp4(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
    // Signature (12 bytes) + fixed header (4 bytes) + AF_INET address block (12 bytes) = 28 bytes total
    let mut h = Vec::new();
    // Signature
    h.extend_from_slice(b"\r\n\r\n\x00\r\nQUIT\n");
    // version=2, command=PROXY (0x21)
    h.push(0x21);
    // AF_INET (0x1) + STREAM (0x1) = 0x11
    h.push(0x11);
    // addr_len = 12 (AF_INET: 4+4+2+2)
    h.extend_from_slice(&12u16.to_be_bytes());
    // src IP
    h.extend_from_slice(&src);
    // dst IP
    h.extend_from_slice(&dst);
    // src port
    h.extend_from_slice(&src_port.to_be_bytes());
    // dst port
    h.extend_from_slice(&dst_port.to_be_bytes());
    h
}

fn v2_local_command() -> Vec<u8> {
    let mut h = Vec::new();
    h.extend_from_slice(b"\r\n\r\n\x00\r\nQUIT\n");
    // version=2, command=LOCAL (0x20)
    h.push(0x20);
    // AF_UNSPEC + UNSPEC (0x00)
    h.push(0x00);
    // addr_len = 0
    h.extend_from_slice(&0u16.to_be_bytes());
    h
}

fn v2_header_tcp6(src: [u8; 16], dst: [u8; 16], src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut h = Vec::new();
    h.extend_from_slice(b"\r\n\r\n\x00\r\nQUIT\n");
    // version=2, command=PROXY (0x21)
    h.push(0x21);
    // AF_INET6 (0x2) + STREAM (0x1) = 0x21
    h.push(0x21);
    // addr_len = 36 (AF_INET6: 16+16+2+2)
    h.extend_from_slice(&36u16.to_be_bytes());
    h.extend_from_slice(&src);
    h.extend_from_slice(&dst);
    h.extend_from_slice(&src_port.to_be_bytes());
    h.extend_from_slice(&dst_port.to_be_bytes());
    h
}

#[tokio::test]
async fn v2_tcp4_happy_path() {
    let header = v2_header_tcp4([10, 0, 0, 1], [10, 0, 0, 2], 9000, 5432);
    let result = parse_bytes(&header).await.expect("parse should succeed");
    match result {
        ProxyProtocolResult::Forwarded { src, dst } => {
            assert_eq!(src.ip(), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
            assert_eq!(src.port(), 9000);
            assert_eq!(dst.ip(), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
            assert_eq!(dst.port(), 5432);
        }
        _ => panic!("expected Forwarded, got NoAddress"),
    }
}

#[tokio::test]
async fn v2_tcp6_happy_path() {
    let mut src = [0u8; 16];
    src[15] = 1; // ::1
    let mut dst = [0u8; 16];
    dst[15] = 2; // ::2
    let header = v2_header_tcp6(src, dst, 1234, 5678);
    let result = parse_bytes(&header).await.expect("parse should succeed");
    match result {
        ProxyProtocolResult::Forwarded { src, .. } => {
            assert_eq!(src.port(), 1234);
        }
        _ => panic!("expected Forwarded, got NoAddress"),
    }
}

#[tokio::test]
async fn v2_local_command_returns_no_address() {
    let header = v2_local_command();
    let result = parse_bytes(&header).await.expect("parse should succeed");
    assert!(matches!(result, ProxyProtocolResult::NoAddress));
}

#[tokio::test]
async fn v2_unspec_af_returns_no_address() {
    // AF_UNSPEC with PROXY command — keep socket peer.
    let mut h = Vec::new();
    h.extend_from_slice(b"\r\n\r\n\x00\r\nQUIT\n");
    h.push(0x21); // PROXY command
    h.push(0x00); // AF_UNSPEC + UNSPEC transport
    h.extend_from_slice(&0u16.to_be_bytes());
    let result = parse_bytes(&h).await.expect("parse should succeed");
    assert!(matches!(result, ProxyProtocolResult::NoAddress));
}

// ── PROXY v2 error paths ──────────────────────────────────────────────────────

#[tokio::test]
async fn v2_bad_version_rejected() {
    let mut h = Vec::new();
    h.extend_from_slice(b"\r\n\r\n\x00\r\nQUIT\n");
    // version=1 (0x10) instead of 2 (0x20)
    h.push(0x11);
    h.push(0x11);
    h.extend_from_slice(&12u16.to_be_bytes());
    h.extend_from_slice(&[0u8; 12]);
    let err = parse_bytes(&h).await.expect_err("should fail");
    assert!(matches!(err, ProxyProtocolError::Malformed(_)));
}

#[tokio::test]
async fn v2_length_exceeds_cap_rejected() {
    let mut h = Vec::new();
    h.extend_from_slice(b"\r\n\r\n\x00\r\nQUIT\n");
    h.push(0x21);
    h.push(0x11);
    // addr_len = 513 (> V2_MAX_ADDR_LEN = 512)
    h.extend_from_slice(&513u16.to_be_bytes());
    let err = parse_bytes(&h).await.expect_err("should fail");
    assert!(matches!(err, ProxyProtocolError::V2LengthExceeded(513)));
}

#[tokio::test]
async fn v2_truncated_addr_block_rejected() {
    // Claim 12 bytes but provide only 6
    let mut h = Vec::new();
    h.extend_from_slice(b"\r\n\r\n\x00\r\nQUIT\n");
    h.push(0x21);
    h.push(0x11);
    h.extend_from_slice(&12u16.to_be_bytes());
    h.extend_from_slice(&[0u8; 6]); // only 6 bytes, not 12
    let err = parse_bytes(&h).await.expect_err("should fail");
    assert!(matches!(err, ProxyProtocolError::Io(_)));
}

#[tokio::test]
async fn v2_unix_af_returns_no_address() {
    // AF_UNIX (0x03) — not supported, keep socket peer
    let mut h = Vec::new();
    h.extend_from_slice(b"\r\n\r\n\x00\r\nQUIT\n");
    h.push(0x21);
    h.push(0x31); // AF_UNIX (0x3) + STREAM (0x1)
    // AF_UNIX block: 108+108+2+2 = 220 bytes (but we claim 0 for simplicity — since we return early)
    // Actually let's claim 8 bytes and provide them
    h.extend_from_slice(&8u16.to_be_bytes());
    h.extend_from_slice(&[0u8; 8]);
    let result = parse_bytes(&h).await.expect("parse should succeed");
    assert!(matches!(result, ProxyProtocolResult::NoAddress));
}

/// Transports 0x3 to 0xf "must be rejected as invalid by receivers". They used
/// to pass as if the header carried no address. A LOCAL header is accepted with
/// any value there, because its family and transport are ignored.
#[tokio::test]
async fn v2_reserved_transport_rejected_for_every_family() {
    for family in 0x0u8..=0x3 {
        for transport in 0x0u8..=0xf {
            for (command, reserved_is_refused) in [(0x21u8, true), (0x20, false)] {
                let mut h = Vec::new();
                h.extend_from_slice(b"\r\n\r\n\x00\r\nQUIT\n");
                h.push(command);
                h.push(family << 4 | transport);
                // Long enough for every family, AF_UNIX included.
                h.extend_from_slice(&216u16.to_be_bytes());
                h.extend_from_slice(&[1u8; 216]);
                let result = parse_bytes(&h).await;
                let refused = matches!(result, Err(ProxyProtocolError::Malformed(_)));
                assert_eq!(
                    refused,
                    reserved_is_refused && transport > 0x2,
                    "command byte {command:#04x}, family {family:#x}, transport {transport:#x}: \
                     {result:?}"
                );
                if command == 0x20 {
                    assert!(
                        matches!(result, Ok(ProxyProtocolResult::NoAddress)),
                        "a LOCAL header never names a client: {result:?}"
                    );
                }
                assert!(refused || result.is_ok(), "{result:?}");
            }
        }
    }
}

// ── apply_proxy_result ───────────────────────────────────────────────────────

#[test]
fn apply_result_forwarded_separates_ips() {
    let peer: SocketAddr = "10.0.0.1:9999".parse().unwrap();
    let forwarded_src: SocketAddr = "203.0.113.5:12345".parse().unwrap();
    let forwarded_dst: SocketAddr = "10.0.0.2:80".parse().unwrap();
    let result = ProxyProtocolResult::Forwarded {
        src: forwarded_src,
        dst: forwarded_dst,
    };
    let (client_ip, direct_ip) = apply_proxy_result(result, &peer);
    assert_eq!(client_ip, "203.0.113.5");
    assert_eq!(direct_ip, "10.0.0.1");
}

#[test]
fn apply_result_no_address_uses_peer_for_both() {
    let peer: SocketAddr = "172.16.0.50:8888".parse().unwrap();
    let (client_ip, direct_ip) = apply_proxy_result(ProxyProtocolResult::NoAddress, &peer);
    assert_eq!(client_ip, "172.16.0.50");
    assert_eq!(direct_ip, "172.16.0.50");
}

#[test]
fn apply_result_canonicalizes_mapped_ipv4_before_stream_plugins() {
    let peer = "[::ffff:10.0.0.1]:1234".parse().unwrap();
    let result = ProxyProtocolResult::Forwarded {
        src: "[::ffff:192.0.2.10]:4321".parse().unwrap(),
        dst: "[2001:db8::1]:443".parse().unwrap(),
    };

    let (client_ip, direct_ip) = apply_proxy_result(result, &peer);
    assert_eq!(client_ip, "192.0.2.10");
    assert_eq!(direct_ip, "10.0.0.1");
}

// ── PROXY v2 encoder (outbound) ───────────────────────────────────────────────

#[tokio::test]
async fn encode_v2_ipv4_round_trips_through_parser() {
    use ferrum_edge::proxy::proxy_protocol::encode_v2_proxy_header;
    use std::net::Ipv4Addr;

    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 12345);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 5432);
    let header = encode_v2_proxy_header(src, dst);
    assert_eq!(header.len(), 28, "AF_INET header is signature+fixed+12");

    let result = parse_bytes(&header)
        .await
        .expect("encoded header must parse");
    match result {
        ProxyProtocolResult::Forwarded {
            src: parsed_src,
            dst: parsed_dst,
        } => {
            assert_eq!(parsed_src, src);
            assert_eq!(parsed_dst, dst);
        }
        ProxyProtocolResult::NoAddress => panic!("expected Forwarded"),
    }
}

#[tokio::test]
async fn encode_v2_ipv6_round_trips_through_parser() {
    use ferrum_edge::proxy::proxy_protocol::encode_v2_proxy_header;
    use std::net::Ipv6Addr;

    let src = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        50000,
    );
    let dst = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
        443,
    );
    let header = encode_v2_proxy_header(src, dst);
    assert_eq!(header.len(), 52, "AF_INET6 header is signature+fixed+36");

    let result = parse_bytes(&header)
        .await
        .expect("encoded header must parse");
    match result {
        ProxyProtocolResult::Forwarded {
            src: parsed_src,
            dst: parsed_dst,
        } => {
            assert_eq!(parsed_src, src);
            assert_eq!(parsed_dst, dst);
        }
        ProxyProtocolResult::NoAddress => panic!("expected Forwarded"),
    }
}

#[tokio::test]
async fn encode_v2_mixed_family_promotes_to_ipv6_mapped() {
    use ferrum_edge::proxy::proxy_protocol::encode_v2_proxy_header;
    use std::net::{Ipv4Addr, Ipv6Addr};

    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 4000);
    let dst = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        443,
    );
    let header = encode_v2_proxy_header(src, dst);
    assert_eq!(header.len(), 52);

    let result = parse_bytes(&header)
        .await
        .expect("mixed-family header must parse as AF_INET6");
    match result {
        ProxyProtocolResult::Forwarded {
            src: parsed_src,
            dst: parsed_dst,
        } => {
            assert_eq!(
                parsed_src.ip(),
                IpAddr::V6(Ipv4Addr::new(203, 0, 113, 10).to_ipv6_mapped())
            );
            assert_eq!(parsed_src.port(), 4000);
            assert_eq!(parsed_dst, dst);
        }
        ProxyProtocolResult::NoAddress => panic!("expected Forwarded"),
    }
}

#[test]
fn outbound_v2_addrs_preserve_original_destination_tuple() {
    use ferrum_edge::proxy::proxy_protocol::outbound_v2_addrs;
    use std::net::Ipv4Addr;

    let client = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    let dest = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 9999);
    let (src, dst) = outbound_v2_addrs(client, 4321, Some(dest), Some(8443), Some(local))
        .expect("addrs should resolve");
    assert_eq!(src, SocketAddr::new(client, 4321));
    assert_eq!(dst, SocketAddr::new(dest, 8443));
}

#[test]
fn outbound_v2_addrs_fall_back_to_local_listener() {
    use ferrum_edge::proxy::proxy_protocol::outbound_v2_addrs;
    use std::net::Ipv4Addr;

    let client = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 9999);
    let (src, dst) =
        outbound_v2_addrs(client, 4321, None, None, Some(local)).expect("fallback should work");
    assert_eq!(src.port(), 4321);
    assert_eq!(dst.ip(), local.ip());
    assert_eq!(
        dst.port(),
        local.port(),
        "fallback preserves the accepted socket's complete local tuple"
    );
}

#[test]
fn outbound_v2_addrs_reject_half_populated_original_destination() {
    use ferrum_edge::proxy::proxy_protocol::outbound_v2_addrs;
    use std::net::Ipv4Addr;

    let client = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    let dest = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
    assert!(outbound_v2_addrs(client, 4321, Some(dest), None, Some(local)).is_none());
    assert!(outbound_v2_addrs(client, 4321, None, Some(8443), Some(local)).is_none());
}

#[test]
fn outbound_v2_addrs_fail_closed_without_destination() {
    use ferrum_edge::proxy::proxy_protocol::outbound_v2_addrs;
    use std::net::Ipv4Addr;

    let client = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    assert!(outbound_v2_addrs(client, 4321, None, None, None).is_none());
}

// ── Boundary size test ────────────────────────────────────────────────────────

#[tokio::test]
async fn v1_exact_max_length_accepted() {
    // 107 bytes before CRLF = maximum allowed. Build one that's exactly at the limit.
    // "PROXY TCP4 " = 11 chars, "192.168.1.50 192.168.1.1 " = 26 chars, ports "12345 80" = 8 chars
    // Total so far = 45 chars. Pad with spaces to reach exactly 107 before CRLF.
    // But a real parser would reject extra fields — use the UNKNOWN form which ignores trailing data.
    let mut header = String::from("PROXY UNKNOWN ");
    while header.len() < 107 {
        header.push('x');
    }
    assert_eq!(header.len(), 107);
    header.push_str("\r\n");
    let result = parse_bytes(header.as_bytes())
        .await
        .expect("should succeed");
    assert!(matches!(result, ProxyProtocolResult::NoAddress));
}

// ── Version-restricted reads (issue #5768) ────────────────────────────────────

/// Parse `data` delivered over loopback TCP, returning the outcome and how
/// many of its bytes the reader consumed.
async fn parse_accepting(
    data: &[u8],
    accepted: AcceptedProxyVersions,
) -> (Result<ProxyProtocolResult, ProxyProtocolError>, u64) {
    let (mut client, mut server) = tcp_pair().await;
    client.write_all(data).await.expect("write header bytes");
    client
        .shutdown()
        .await
        .expect("shut down client write half");
    let result = parse_tcp(&mut server, accepted).await;
    let consumed = data.len() - remaining_bytes(&mut server).await.len();
    (result, consumed as u64)
}

const V1_TCP4: &[u8] = b"PROXY TCP4 192.168.1.50 192.168.1.1 12345 80\r\n";

#[tokio::test]
async fn v1_only_accepts_v1_and_refuses_v2() {
    let (result, _) = parse_accepting(V1_TCP4, AcceptedProxyVersions::V1Only).await;
    assert!(matches!(result, Ok(ProxyProtocolResult::Forwarded { .. })));

    let v2 = v2_header_tcp4([10, 0, 0, 1], [10, 0, 0, 2], 1000, 443);
    let (result, consumed) = parse_accepting(&v2, AcceptedProxyVersions::V1Only).await;
    assert!(matches!(
        result,
        Err(ProxyProtocolError::VersionNotAccepted("v2"))
    ));
    assert_eq!(consumed, 6, "only the signature prefix is read");
}

#[tokio::test]
async fn v2_only_accepts_v2_and_refuses_v1() {
    let v2 = v2_header_tcp4([10, 0, 0, 1], [10, 0, 0, 2], 1000, 443);
    let (result, _) = parse_accepting(&v2, AcceptedProxyVersions::V2Only).await;
    assert!(matches!(result, Ok(ProxyProtocolResult::Forwarded { .. })));

    let (result, consumed) = parse_accepting(V1_TCP4, AcceptedProxyVersions::V2Only).await;
    assert!(matches!(
        result,
        Err(ProxyProtocolError::VersionNotAccepted("v1"))
    ));
    assert_eq!(consumed, 6, "only the signature prefix is read");
}

#[tokio::test]
async fn any_accepts_both_versions() {
    let v2 = v2_header_tcp4([10, 0, 0, 1], [10, 0, 0, 2], 1000, 443);
    for header in [V1_TCP4.to_vec(), v2] {
        let (result, consumed) = parse_accepting(&header, AcceptedProxyVersions::Any).await;
        assert!(matches!(result, Ok(ProxyProtocolResult::Forwarded { .. })));
        assert_eq!(consumed, header.len() as u64, "whole header consumed");
    }
    let (result, _) = parse_accepting(b"GET / HTTP/1.1\r\n", AcceptedProxyVersions::Any).await;
    assert!(matches!(result, Err(ProxyProtocolError::InvalidSignature)));
}

// ── Peek-based v1 reads on a raw TcpStream (issue #5839) ──────────────────────

/// A connected loopback pair: `(client, accepted)`. The client writes the
/// PROXY header; the accepted side is what the listener parses.
async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("listener addr");
    let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let client = client.expect("connect");
    client.set_nodelay(true).expect("nodelay");
    (client, accepted.expect("accept").0)
}

async fn parse_tcp(
    stream: &mut TcpStream,
    accepted: AcceptedProxyVersions,
) -> Result<ProxyProtocolResult, ProxyProtocolError> {
    read_proxy_header_accepting_tcp(stream, Some(2), accepted).await
}

/// Everything left in `stream` after the header: the client must have shut
/// down its write half so this terminates.
async fn remaining_bytes(stream: &mut TcpStream) -> Vec<u8> {
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
        .await
        .expect("remaining bytes within the deadline")
        .expect("read remaining bytes");
    rest
}

fn assert_v1_tcp4_forwarded(result: Result<ProxyProtocolResult, ProxyProtocolError>) {
    match result {
        Ok(ProxyProtocolResult::Forwarded { src, dst }) => {
            assert_eq!(src, "192.168.1.50:12345".parse::<SocketAddr>().unwrap());
            assert_eq!(dst, "192.168.1.1:80".parse::<SocketAddr>().unwrap());
        }
        other => panic!("expected Forwarded, got {other:?}"),
    }
}

#[tokio::test]
async fn tcp_v1_header_in_one_segment_leaves_following_request_bytes() {
    let (mut client, mut server) = tcp_pair().await;
    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let mut segment = V1_TCP4.to_vec();
    segment.extend_from_slice(request);
    client.write_all(&segment).await.unwrap();
    client.shutdown().await.unwrap();

    assert_v1_tcp4_forwarded(parse_tcp(&mut server, AcceptedProxyVersions::V1Only).await);
    assert_eq!(
        remaining_bytes(&mut server).await,
        request,
        "request bytes after the CRLF must stay in the socket for Hyper"
    );
}

#[tokio::test]
async fn tcp_v1_header_leaves_a_following_client_hello_untouched() {
    let (mut client, mut server) = tcp_pair().await;
    // TLS handshake record header + ClientHello type and a few body bytes.
    let client_hello = [0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x03];
    let mut segment = V1_TCP4.to_vec();
    segment.extend_from_slice(&client_hello);
    client.write_all(&segment).await.unwrap();
    client.shutdown().await.unwrap();

    assert_v1_tcp4_forwarded(parse_tcp(&mut server, AcceptedProxyVersions::Any).await);
    assert_eq!(remaining_bytes(&mut server).await, client_hello);
}

#[tokio::test]
async fn tcp_v1_header_split_across_delayed_writes() {
    let (mut client, mut server) = tcp_pair().await;
    let request = b"GET / HTTP/1.1\r\n\r\n";
    let writer = tokio::spawn(async move {
        // Split mid-token, then between CR and LF, with the request riding in
        // the same write as the final LF.
        let (head, lf) = V1_TCP4.split_at(V1_TCP4.len() - 1);
        for chunk in [&head[..3], &head[3..9], &head[9..27], &head[27..]] {
            client.write_all(chunk).await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let mut last = lf.to_vec();
        last.extend_from_slice(request);
        client.write_all(&last).await.unwrap();
        client.shutdown().await.unwrap();
        client
    });

    assert_v1_tcp4_forwarded(parse_tcp(&mut server, AcceptedProxyVersions::V1Only).await);
    assert_eq!(remaining_bytes(&mut server).await, request);
    drop(writer.await.unwrap());
}

#[tokio::test]
async fn tcp_v1_oversized_header_without_crlf_is_refused() {
    let (mut client, mut server) = tcp_pair().await;
    let mut oversized = b"PROXY UNKNOWN ".to_vec();
    oversized.resize(200, b'x');
    client.write_all(&oversized).await.unwrap();
    client.shutdown().await.unwrap();

    let err = parse_tcp(&mut server, AcceptedProxyVersions::V1Only)
        .await
        .expect_err("a line with no CRLF inside the cap must be refused");
    assert!(matches!(err, ProxyProtocolError::V1TooLong), "{err:?}");
    // Exactly the capped 109 bytes were consumed, as with the byte-wise reader.
    assert_eq!(remaining_bytes(&mut server).await.len(), 200 - 109);
}

#[tokio::test]
async fn tcp_v1_oversized_header_split_across_writes_is_refused() {
    let (mut client, mut server) = tcp_pair().await;
    let writer = tokio::spawn(async move {
        client.write_all(b"PROXY UNKNOWN ").await.unwrap();
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if client.write_all(&[b'x'; 20]).await.is_err() {
                break;
            }
        }
        client
    });

    let err = parse_tcp(&mut server, AcceptedProxyVersions::Any)
        .await
        .expect_err("oversized line must be refused");
    assert!(matches!(err, ProxyProtocolError::V1TooLong), "{err:?}");
    drop(server);
    drop(writer.await.unwrap());
}

#[tokio::test]
async fn tcp_v1_exact_max_length_accepted() {
    let (mut client, mut server) = tcp_pair().await;
    let mut header = b"PROXY UNKNOWN ".to_vec();
    header.resize(107, b'x');
    header.extend_from_slice(b"\r\nnext");
    client.write_all(&header).await.unwrap();
    client.shutdown().await.unwrap();

    let result = parse_tcp(&mut server, AcceptedProxyVersions::V1Only).await;
    assert!(
        matches!(result, Ok(ProxyProtocolResult::NoAddress)),
        "{result:?}"
    );
    assert_eq!(remaining_bytes(&mut server).await, b"next");
}

#[tokio::test]
async fn tcp_v1_peer_close_mid_header_is_an_io_error() {
    let (mut client, mut server) = tcp_pair().await;
    client.write_all(b"PROXY TCP4 10.0.0.1 10.").await.unwrap();
    client.shutdown().await.unwrap();

    let err = parse_tcp(&mut server, AcceptedProxyVersions::V1Only)
        .await
        .expect_err("a truncated header must fail");
    match err {
        ProxyProtocolError::Io(e) => assert_eq!(e.kind(), std::io::ErrorKind::UnexpectedEof),
        other => panic!("expected an UnexpectedEof I/O error, got {other:?}"),
    }
}

#[tokio::test]
async fn tcp_v1_peer_close_after_lone_cr_is_an_io_error() {
    let (mut client, mut server) = tcp_pair().await;
    let (head, _lf) = V1_TCP4.split_at(V1_TCP4.len() - 1);
    client.write_all(head).await.unwrap();
    client.shutdown().await.unwrap();

    let err = parse_tcp(&mut server, AcceptedProxyVersions::V1Only)
        .await
        .expect_err("a header without its LF must fail");
    assert!(matches!(err, ProxyProtocolError::Io(_)), "{err:?}");
}

#[tokio::test]
async fn tcp_v1_stalled_partial_header_times_out() {
    let (mut client, mut server) = tcp_pair().await;
    client.write_all(b"PROXY TCP4 192.168.1.50").await.unwrap();

    let started = std::time::Instant::now();
    let err = read_proxy_header_accepting_tcp(&mut server, Some(1), AcceptedProxyVersions::V1Only)
        .await
        .expect_err("a stalled header must time out");
    assert!(matches!(err, ProxyProtocolError::Timeout), "{err:?}");
    assert!(started.elapsed() >= Duration::from_millis(900));
    drop(client);
}

#[tokio::test]
async fn tcp_v1_deadline_is_total_across_peek_rounds() {
    let (mut client, mut server) = tcp_pair().await;
    // Every byte arrives well inside the deadline of the previous one, so only
    // a deadline spanning the whole header (not one per peek) can fire.
    let writer = tokio::spawn(async move {
        client.write_all(b"PROXY TCP4 ").await.unwrap();
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            if client.write_all(b"1").await.is_err() {
                break;
            }
        }
        client
    });

    let started = std::time::Instant::now();
    let err = read_proxy_header_accepting_tcp(&mut server, Some(1), AcceptedProxyVersions::Any)
        .await
        .expect_err("a trickled header must hit the total deadline");
    let elapsed = started.elapsed();
    assert!(matches!(err, ProxyProtocolError::Timeout), "{err:?}");
    assert!(elapsed >= Duration::from_millis(900), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(2500), "{elapsed:?}");
    drop(server);
    writer.abort();
}

#[test]
fn v1_line_end_pairs_a_consumed_cr_with_a_new_lf() {
    // Round one consumed through the CR; round two peeked only the LF.
    let line = b"PROXY UNKNOWN\r\n";
    assert_eq!(v1_line_end(line, 14, 15), Some(15));
}

#[test]
fn v1_line_end_finds_crlf_entirely_in_new_bytes() {
    let line = b"PROXY UNKNOWN\r\nGET / HTTP/1.1";
    assert_eq!(v1_line_end(line, 6, 15), Some(15));
    // Bytes after the terminator are never included in the line end.
    assert_eq!(v1_line_end(line, 6, line.len()), Some(15));
    assert_eq!(v1_line_end(line, 13, line.len()), Some(15));
}

#[test]
fn v1_line_end_ignores_a_lone_cr() {
    assert_eq!(v1_line_end(b"PROXY A\rB\r", 6, 10), None);
    assert_eq!(v1_line_end(b"PROXY A\rB", 6, 9), None);
    // A CR consumed earlier followed by a non-LF new byte is not a terminator.
    assert_eq!(v1_line_end(b"PROXY A\rB", 8, 9), None);
}

#[test]
fn v1_line_end_never_rematches_a_crlf_in_consumed_bytes() {
    // The CRLF at 7..9 lies entirely in the consumed prefix.
    let stale = b"PROXY A\r\nBC";
    assert_eq!(v1_line_end(stale, 9, 11), None);
    let later = b"PROXY A\r\nBC\r\n";
    assert_eq!(v1_line_end(later, 9, 13), Some(13));
}

#[test]
fn v1_line_end_without_new_bytes_is_none() {
    let line = b"PROXY UNKNOWN\r\n";
    assert_eq!(v1_line_end(line, 15, 15), None);
    assert_eq!(v1_line_end(line, 14, 14), None);
    assert_eq!(v1_line_end(line, 10, 4), None);
    // `available` past the buffer is clamped rather than panicking.
    assert_eq!(v1_line_end(line, 6, 500), Some(15));
}

#[tokio::test]
async fn v1_non_utf8_and_empty_lines_are_malformed() {
    for case in [
        b"PROXY TCP4 1.2.3.4 5.6.7.8 1 \xff\r\n".as_slice(),
        b"PROXY \r\n".as_slice(),
    ] {
        let err = parse_bytes(case).await.expect_err("malformed v1 line");
        assert!(
            matches!(err, ProxyProtocolError::Malformed(_)),
            "expected Malformed for {:?}, got {err:?}",
            String::from_utf8_lossy(case)
        );
    }
}

// ── Forged or damaged headers must not yield a client address ────────────────

fn outcome(result: Result<ProxyProtocolResult, ProxyProtocolError>) -> &'static str {
    match result {
        Ok(ProxyProtocolResult::Forwarded { .. }) => "forwarded",
        Ok(ProxyProtocolResult::NoAddress) => "no address",
        Err(ProxyProtocolError::Malformed(_)) => "malformed",
        Err(ProxyProtocolError::InvalidSignature) => "invalid signature",
        Err(_) => "other error",
    }
}

#[tokio::test]
async fn v1_incomplete_or_inconsistent_address_lines_are_malformed() {
    for line in [
        "PROXY",
        "PROXY TCP4",
        "PROXY TCP4 1.2.3.4",
        "PROXY TCP4 1.2.3.4 5.6.7.8",
        "PROXY TCP4 1.2.3.4 not-an-ip 100 200",
        "PROXY TCP4 1.2.3.4 5.6.7.8 100 not-a-port",
        "PROXY TCP4 1.2.3.4 5.6.7.8 65536 200",
        "PROXY TCP4 1.2.3.4 5.6.7.8 100 65536",
        "PROXY TCP4 1.2.3.4 2001:db8::1 100 200",
        "PROXY TCP6 1.2.3.4 2001:db8::1 100 200",
        "PROXY TCP6 2001:db8::1 1.2.3.4 100 200",
    ] {
        let result = parse_bytes(format!("{line}\r\n").as_bytes()).await;
        // A bare keyword is refused before the line is parsed.
        let got = outcome(result);
        assert!(
            got == "malformed" || (line == "PROXY" && got == "invalid signature"),
            "{line:?} gave {got}"
        );
    }
}

#[tokio::test]
async fn v2_signature_is_checked_over_all_twelve_bytes() {
    let valid = v2_header_tcp4([10, 0, 0, 1], [10, 0, 0, 2], 9000, 5432);
    assert_eq!(outcome(parse_bytes(&valid).await), "forwarded");
    for position in 0..12 {
        let mut damaged = valid.clone();
        damaged[position] ^= 0x01;
        assert_eq!(
            outcome(parse_bytes(&damaged).await),
            "invalid signature",
            "signature byte {position} was not checked"
        );
    }
}

#[tokio::test]
async fn v2_unsupported_command_or_family_is_malformed() {
    let valid = v2_header_tcp4([10, 0, 0, 1], [10, 0, 0, 2], 9000, 5432);
    for (label, offset, value) in [
        ("command 0x2", 12, 0x22),
        ("command 0xf", 12, 0x2f),
        ("family 0x4", 13, 0x41),
        ("family 0xf", 13, 0xf1),
    ] {
        let mut header = valid.clone();
        header[offset] = value;
        assert_eq!(outcome(parse_bytes(&header).await), "malformed", "{label}");
    }
}

/// The declared length is attacker-controlled: a block shorter than the family
/// needs must be refused, never read past or padded with zeros.
#[tokio::test]
async fn v2_address_block_shorter_than_its_family_is_malformed() {
    let inet = v2_header_tcp4([10, 0, 0, 1], [10, 0, 0, 2], 9000, 5432);
    let inet6 = v2_header_tcp6([1; 16], [2; 16], 9000, 5432);
    for (family, full, needed) in [("AF_INET", &inet, 12u16), ("AF_INET6", &inet6, 36u16)] {
        for declared in 0..needed {
            let mut header = full[..16 + usize::from(declared)].to_vec();
            header[14..16].copy_from_slice(&declared.to_be_bytes());
            assert_eq!(
                outcome(parse_bytes(&header).await),
                "malformed",
                "{family} with a {declared}-byte block"
            );
        }
        assert_eq!(outcome(parse_bytes(full).await), "forwarded", "{family}");
    }
}

/// A datagram (or unspecified) transport does not describe this TCP
/// connection, so its addresses must not replace the socket peer.
#[tokio::test]
async fn v2_non_stream_transport_keeps_the_socket_peer() {
    let inet = v2_header_tcp4([10, 0, 0, 1], [10, 0, 0, 2], 9000, 5432);
    let inet6 = v2_header_tcp6([1; 16], [2; 16], 9000, 5432);
    for (family, header) in [(0x10u8, inet), (0x20, inet6)] {
        for transport in [0x00u8, 0x02] {
            let mut header = header.clone();
            header[13] = family | transport;
            assert_eq!(
                outcome(parse_bytes(&header).await),
                "no address",
                "family/transport byte {:#04x}",
                family | transport
            );
        }
    }
}
