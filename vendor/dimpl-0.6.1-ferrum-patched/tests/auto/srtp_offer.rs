//! `ConfigBuilder::offer_srtp(false)`: a client omits `use_srtp` (RFC 5764)
//! from every ClientHello, including cookie retries, and refuses a server
//! that selects an SRTP profile anyway. The default still offers it.

#![cfg(feature = "rcgen")]

use std::sync::Arc;
use std::time::Instant;

use dimpl::{Config, Dtls, DtlsCertificate, Error, certificate};

use crate::client_retry::{Hello, challenge, next_hello, record};
use crate::common::*;

const EXT_USE_SRTP: u16 = 14;

fn offers_use_srtp(hello: &Hello) -> bool {
    hello
        .extensions
        .iter()
        .any(|(kind, _)| *kind == EXT_USE_SRTP)
}

fn no_srtp_config() -> Arc<Config> {
    Arc::new(Config::builder().offer_srtp(false).build().expect("config"))
}

fn first_hello(
    new: fn(Arc<Config>, DtlsCertificate, Instant) -> Dtls,
    config: Arc<Config>,
) -> (Dtls, Hello) {
    let now = Instant::now();
    let cert = certificate::generate_self_signed_certificate().expect("certificate");
    let mut client = new(config, cert, now);
    client.set_active(true);
    client.handle_timeout(now).expect("timeout");
    let hello = next_hello(&mut client);
    (client, hello)
}

#[test]
fn use_srtp_is_offered_by_default() {
    for new in [Dtls::new_auto, Dtls::new_12, Dtls::new_13] {
        let (_, hello) = first_hello(new, default_config());
        assert!(offers_use_srtp(&hello));
    }
}

#[test]
fn offer_srtp_false_omits_use_srtp_from_every_client_hello() {
    for new in [Dtls::new_auto, Dtls::new_12, Dtls::new_13] {
        let (_, hello) = first_hello(new, no_srtp_config());
        assert!(!offers_use_srtp(&hello));
    }
    // Cookie retries keep the offer without use_srtp.
    for (new, dtls13) in [
        (Dtls::new_auto as fn(_, _, _) -> _, false),
        (Dtls::new_12, false),
        (Dtls::new_auto, true),
        (Dtls::new_13, true),
    ] {
        let (mut client, first) = first_hello(new, no_srtp_config());
        client
            .handle_packet(&challenge(dtls13, None))
            .expect("challenge");
        let retry = next_hello(&mut client);
        assert_eq!(first.parameters, retry.parameters);
        assert!(!offers_use_srtp(&retry));
    }
}

#[test]
fn offer_srtp_false_rejects_unsolicited_use_srtp_in_server_hello() {
    // DTLS 1.2 ServerHello: version, random, empty session ID,
    // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, null compression,
    // extended_master_secret and an unsolicited use_srtp.
    let mut body = vec![0xFE, 0xFD];
    body.extend_from_slice(&[0x11; 32]);
    body.extend_from_slice(&[0, 0xC0, 0x2B, 0]);
    let extensions = [
        0x00, 0x17, 0, 0, // extended_master_secret
        0x00, 0x0E, 0, 5, 0, 2, 0x00, 0x01, 0, // use_srtp: SRTP_AES128_CM_SHA1_80
    ];
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    let server_hello = record(2, &body);

    let (mut client, _) = first_hello(Dtls::new_12, no_srtp_config());
    let err = client
        .handle_packet(&server_hello)
        .expect_err("unsolicited use_srtp must fail the handshake");
    assert!(matches!(err, Error::SecurityError(_)), "{err:?}");

    // The default configuration offered use_srtp, so the same reply is accepted.
    let (mut client, _) = first_hello(Dtls::new_12, default_config());
    client
        .handle_packet(&server_hello)
        .expect("solicited use_srtp is accepted");
}

#[test]
fn offer_srtp_false_completes_handshakes_without_keying_material() {
    let cases: [(fn(Arc<Config>, DtlsCertificate, Instant) -> Dtls, _); 3] = [
        (Dtls::new_auto, Dtls::new_12 as fn(_, _, _) -> _),
        (Dtls::new_auto, Dtls::new_13),
        (Dtls::new_12, Dtls::new_auto),
    ];
    for (client_new, server_new) in cases {
        let mut now = Instant::now();
        let client_cert = certificate::generate_self_signed_certificate().expect("client cert");
        let server_cert = certificate::generate_self_signed_certificate().expect("server cert");
        let mut client = client_new(no_srtp_config(), client_cert, now);
        client.set_active(true);
        let mut server = server_new(default_config(), server_cert, now);
        server.set_active(false);

        let (mut client_connected, mut server_connected) = (false, false);
        for _ in 0..40 {
            client.handle_timeout(now).expect("client timeout");
            server.handle_timeout(now).expect("server timeout");
            let client_out = drain_outputs(&mut client);
            let server_out = drain_outputs(&mut server);
            assert!(client_out.keying_material.is_none());
            assert!(server_out.keying_material.is_none());
            client_connected |= client_out.connected;
            server_connected |= server_out.connected;
            deliver_packets(&client_out.packets, &mut server);
            deliver_packets(&server_out.packets, &mut client);
            if client_connected && server_connected {
                break;
            }
            now += std::time::Duration::from_millis(10);
        }
        assert!(client_connected && server_connected, "handshake completes");
    }
}
