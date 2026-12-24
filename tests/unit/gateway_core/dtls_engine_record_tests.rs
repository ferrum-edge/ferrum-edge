//! What the DTLS engine does with records it cannot use.
//!
//! Each test drives two `dimpl::Dtls` endpoints in memory and puts extra or
//! rewritten records next to the genuine ones, or leaves some out. A record that
//! is malformed, out of phase or repeated must be dropped or reported as an error;
//! it must never stop the process, reach the application, or keep the genuine
//! session from working. The last group of tests runs both endpoints on a simulated
//! clock and checks that whatever is lost on the way is sent again.
//!
//! The engine is the vendored one. `docs/upstream-dimpl-patches/003-record-handling/`
//! describes the changes these tests cover.

use std::cell::{Cell, RefCell};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::certificate::generate_self_signed_certificate;
use dimpl::crypto::{
    Aad, Buf, Cipher, CryptoProvider, Dtls12CipherSuite, Dtls13CipherSuite, HashAlgorithm,
    NamedGroup, Nonce, SupportedDtls13CipherSuite, TmpBuf, aws_lc_rs,
};
use dimpl::{Config, ConfigBuilder, Dtls, DtlsCertificateChain, Output, PskResolver};
use ferrum_edge::_test_support::{
    dtls_output_buf_size_for_test, dtls_packet_error_is_droppable_for_test,
};
use ring::agreement::{Algorithm, ECDH_P256, ECDH_P384, EphemeralPrivateKey, X25519};

/// The size of Ferrum's per-session output buffer with the default settings.
const OUTPUT_BUFFER: usize = 16_384 + 64;

const CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
const ACK: u8 = 26;

const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
const HELLO_VERIFY_REQUEST: u8 = 3;
const NEW_SESSION_TICKET: u8 = 4;
const CERTIFICATE: u8 = 11;
const SERVER_KEY_EXCHANGE: u8 = 12;
const CERTIFICATE_REQUEST: u8 = 13;
const CERTIFICATE_VERIFY: u8 = 15;
const CLIENT_KEY_EXCHANGE: u8 = 16;
const FINISHED: u8 = 20;
const KEY_UPDATE: u8 = 24;

const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_EC_POINT_FORMATS: u16 = 11;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_USE_SRTP: u16 = 14;
const EXT_EXTENDED_MASTER_SECRET: u16 = 23;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_COOKIE: u16 = 44;
const EXT_KEY_SHARE: u16 = 51;

const GROUP_P256: u16 = 0x0017;
const GROUP_P384: u16 = 0x0018;
const GROUP_X25519: u16 = 0x001D;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Version {
    Dtls12,
    Dtls13,
    Auto,
}

const VERSIONS: [Version; 2] = [Version::Dtls12, Version::Dtls13];

/// Client and server versions that can connect. Ferrum's own endpoints are `Auto`.
const ENDPOINTS: [(Version, Version); 4] = [
    (Version::Dtls12, Version::Dtls12),
    (Version::Dtls13, Version::Dtls13),
    (Version::Auto, Version::Auto),
    (Version::Auto, Version::Dtls12),
];

/// How long a handshake may take when something is lost once. The engine itself
/// gives up after 40 seconds.
const RECOVERY: Duration = Duration::from_secs(5);

/// Long enough for every timer of a handshake to have run out.
const LONG_AFTER: Duration = Duration::from_secs(300);

fn config_builder() -> ConfigBuilder {
    Config::builder().use_server_cookie(false)
}

fn certificate_chain(length: usize) -> DtlsCertificateChain {
    let leaf = generate_self_signed_certificate().expect("generate certificate");
    DtlsCertificateChain::new(
        vec![leaf.certificate.clone(); length],
        leaf.private_key.clone(),
    )
    .expect("build certificate chain")
}

/// One side of a session and what it has reported so far.
struct Endpoint {
    dtls: Dtls,
    connected: bool,
    closed: bool,
    app_data: Vec<Vec<u8>>,
}

impl Endpoint {
    fn new(
        version: Version,
        is_client: bool,
        config: Arc<Config>,
        chain: DtlsCertificateChain,
        now: Instant,
    ) -> Self {
        let dtls = match version {
            Version::Dtls12 => Dtls::new_12(config, chain, now),
            Version::Dtls13 => Dtls::new_13(config, chain, now),
            Version::Auto => Dtls::new_auto(config, chain, now),
        };
        Self::from_dtls(dtls, is_client)
    }

    fn from_dtls(mut dtls: Dtls, is_client: bool) -> Self {
        if is_client {
            dtls.set_active(true);
        }
        Self {
            dtls,
            connected: false,
            closed: false,
            app_data: Vec::new(),
        }
    }

    fn client(version: Version, now: Instant) -> Self {
        let config = Arc::new(config_builder().build().expect("build config"));
        Self::new(version, true, config, certificate_chain(1), now)
    }

    fn server(version: Version, now: Instant) -> Self {
        let config = Arc::new(config_builder().build().expect("build config"));
        Self::new(version, false, config, certificate_chain(1), now)
    }

    fn tick(&mut self, now: Instant) {
        self.dtls.handle_timeout(now).expect("run timers");
    }

    /// Hand over one datagram the way Ferrum's session drivers do: only an error
    /// they do not drop the datagram for ends the session.
    fn deliver(&mut self, datagram: &[u8]) {
        if let Err(error) = self.dtls.handle_packet(datagram)
            && !dtls_packet_error_is_droppable_for_test(&error)
        {
            panic!("the session must survive this datagram: {error}");
        }
    }

    fn poll(&mut self) -> Vec<Vec<u8>> {
        self.poll_into(OUTPUT_BUFFER)
    }

    fn poll_into(&mut self, buffer_size: usize) -> Vec<Vec<u8>> {
        self.poll_cycle(buffer_size).0
    }

    /// Run one poll cycle. Returns the datagrams to send and when the engine wants
    /// its timers to run next.
    fn poll_cycle(&mut self, buffer_size: usize) -> (Vec<Vec<u8>>, Instant) {
        let mut buf = vec![0; buffer_size];
        let mut datagrams = Vec::new();
        loop {
            match self.dtls.poll_output(&mut buf) {
                Output::Timeout(deadline) => return (datagrams, deadline),
                Output::Packet(datagram) => datagrams.push(datagram.to_vec()),
                Output::Connected => self.connected = true,
                Output::ApplicationData(data) => self.app_data.push(data.to_vec()),
                Output::CloseNotify => self.closed = true,
                _ => {}
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Client,
    Server,
}

struct Pair {
    client: Endpoint,
    server: Endpoint,
    now: Instant,
    sent_by_client: Vec<Vec<u8>>,
}

impl Pair {
    fn new(version: Version) -> Self {
        Self::with_config(version, version, config_builder())
    }

    fn with_config(client: Version, server: Version, config: ConfigBuilder) -> Self {
        let now = Instant::now();
        let config = Arc::new(config.build().expect("build config"));
        Self {
            client: Endpoint::new(client, true, config.clone(), certificate_chain(1), now),
            server: Endpoint::new(server, false, config, certificate_chain(1), now),
            now,
            sent_by_client: Vec::new(),
        }
    }

    fn connected(version: Version) -> Self {
        let mut pair = Self::new(version);
        pair.connect(|_| Vec::new());
        pair
    }

    /// Run the timers of both sides, then deliver what each one sent. `extra`
    /// arrives at both sides ahead of the genuine datagrams.
    fn round(&mut self, extra: &[Vec<u8>]) {
        self.client.tick(self.now);
        self.server.tick(self.now);
        let from_client = self.client.poll();
        let from_server = self.server.poll();
        for datagram in extra.iter().chain(&from_client) {
            self.server.deliver(datagram);
        }
        for datagram in extra.iter().chain(&from_server) {
            self.client.deliver(datagram);
        }
        self.sent_by_client.extend(from_client);
        self.now += Duration::from_millis(10);
    }

    fn connect(&mut self, mut extra: impl FnMut(u16) -> Vec<Vec<u8>>) {
        for round in 0..40 {
            if self.client.connected && self.server.connected {
                return;
            }
            self.round(&extra(round));
        }
        panic!(
            "handshake did not complete: client {}, server {}",
            self.client.connected, self.server.connected
        );
    }

    /// Deliver what both sides send until they are quiet. `network` sees every
    /// flight, which is what one side sends in one poll cycle, and can take
    /// datagrams out of it. Returns when each side wants its timers to run next.
    fn settle(&mut self, network: &mut impl FnMut(Side, &mut Vec<Vec<u8>>)) -> (Instant, Instant) {
        loop {
            let (mut from_client, client_deadline) = self.client.poll_cycle(OUTPUT_BUFFER);
            let (mut from_server, server_deadline) = self.server.poll_cycle(OUTPUT_BUFFER);
            if from_client.is_empty() && from_server.is_empty() {
                return (client_deadline, server_deadline);
            }
            for (side, flight, receiver) in [
                (Side::Client, &mut from_client, &mut self.server),
                (Side::Server, &mut from_server, &mut self.client),
            ] {
                if !flight.is_empty() {
                    network(side, flight);
                }
                for datagram in flight.iter() {
                    receiver.deliver(datagram);
                }
            }
        }
    }

    /// Let the clock run to `end`. As in Ferrum's session drivers, the timers of a
    /// side run only at the deadlines it asks for.
    fn run_until(&mut self, end: Instant, network: &mut impl FnMut(Side, &mut Vec<Vec<u8>>)) {
        let mut wakes_at_this_instant = 0;
        loop {
            let (client_deadline, server_deadline) = self.settle(network);
            let next = client_deadline.min(server_deadline);
            if next > end {
                self.now = end;
                return;
            }
            if next > self.now {
                self.now = next;
                wakes_at_this_instant = 0;
            } else {
                wakes_at_this_instant += 1;
            }
            assert!(
                wakes_at_this_instant < 20,
                "the engine asks for a timer call again without time passing"
            );
            if client_deadline <= self.now {
                self.client.tick(self.now);
            }
            if server_deadline <= self.now {
                self.server.tick(self.now);
            }
        }
    }

    /// Connect over `network`, and check that the session lives on after it.
    fn connect_over(&mut self, network: &mut impl FnMut(Side, &mut Vec<Vec<u8>>)) {
        self.run_until(self.now + RECOVERY, network);
        assert!(
            self.client.connected && self.server.connected,
            "the handshake must recover: client {}, server {}",
            self.client.connected,
            self.server.connected
        );
        self.exchange_without_timers("connected");
        self.run_until(self.now + LONG_AFTER, network);
        self.exchange_without_timers("much later");
    }

    /// Send one message each way and check that it is the next one to arrive.
    fn exchange(&mut self, message: &str) {
        self.exchange_with(message, |pair| {
            pair.round(&[]);
            pair.round(&[]);
        });
    }

    /// Like `exchange`, but does not run any timer.
    fn exchange_without_timers(&mut self, message: &str) {
        self.exchange_with(message, |pair| {
            pair.settle(&mut |_, _| {});
        });
    }

    fn exchange_with(&mut self, message: &str, deliver: impl FnOnce(&mut Self)) {
        let (at_client, at_server) = (self.client.app_data.len(), self.server.app_data.len());
        for endpoint in [&mut self.client, &mut self.server] {
            endpoint
                .dtls
                .send_application_data(message.as_bytes())
                .expect("send application data");
        }
        deliver(self);
        assert_eq!(self.client.app_data[at_client..], [message.as_bytes()]);
        assert_eq!(self.server.app_data[at_server..], [message.as_bytes()]);
    }
}

/// A record with the 13-byte header, used for every DTLS 1.2 record and for the
/// plaintext ones of DTLS 1.3.
fn record(content_type: u8, epoch: u16, sequence: u64, fragment: &[u8]) -> Vec<u8> {
    let mut out = vec![content_type, 0xFE, 0xFD];
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&sequence.to_be_bytes()[2..]);
    out.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
    out.extend_from_slice(fragment);
    out
}

/// A DTLS 1.3 protected record: a unified header with a 16-bit sequence number and
/// a length.
fn unified_record(epoch_bits: u8, sequence: u16, fragment: &[u8]) -> Vec<u8> {
    let mut out = vec![0b0010_1100 | epoch_bits];
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
    out.extend_from_slice(fragment);
    out
}

/// A protected record in the epoch that application data uses. Its content is not
/// something either side encrypted.
fn application_epoch_record(version: Version, sequence: u16, fragment: &[u8]) -> Vec<u8> {
    match version {
        Version::Dtls13 => unified_record(3, sequence, fragment),
        _ => record(APPLICATION_DATA, 1, sequence.into(), fragment),
    }
}

/// An unfragmented plaintext handshake record.
fn handshake_record(msg_type: u8, sequence: u64, message_seq: u16, body: &[u8]) -> Vec<u8> {
    let length = (body.len() as u32).to_be_bytes();
    let mut fragment = vec![msg_type];
    fragment.extend_from_slice(&length[1..]);
    fragment.extend_from_slice(&message_seq.to_be_bytes());
    fragment.extend_from_slice(&[0; 3]);
    fragment.extend_from_slice(&length[1..]);
    fragment.extend_from_slice(body);
    record(HANDSHAKE, 0, sequence, &fragment)
}

/// Split a datagram that only holds records with the 13-byte header.
fn split_records(mut datagram: &[u8]) -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    while !datagram.is_empty() {
        let length = 13 + usize::from(u16::from_be_bytes([datagram[11], datagram[12]]));
        let (first, rest) = datagram.split_at(length);
        records.push(first.to_vec());
        datagram = rest;
    }
    records
}

/// Where a datagram that starts with a hello has the length of its session id.
/// Before it are the record and handshake headers, the version and the random.
const HELLO_SESSION_ID: usize = 13 + 12 + 34;

/// Where a datagram that starts with a hello has the payload of an extension.
fn extension_payload(datagram: &[u8], wanted: u16) -> Option<usize> {
    let u16_at = |at: usize| u16::from_be_bytes([datagram[at], datagram[at + 1]]);
    let mut at = HELLO_SESSION_ID;
    at += 1 + usize::from(datagram[at]);
    if datagram[13] == CLIENT_HELLO {
        at += 1 + usize::from(datagram[at]); // cookie
        at += 2 + usize::from(u16_at(at)); // cipher suites
        at += 1 + usize::from(datagram[at]); // compression methods
    } else {
        at += 2 + 1; // cipher suite and compression method
    }
    let end = at + 2 + usize::from(u16_at(at));
    at += 2;
    while at < end {
        if u16_at(at) == wanted {
            return Some(at + 4);
        }
        at += 4 + usize::from(u16_at(at + 2));
    }
    None
}

fn is_plaintext_handshake(record: &[u8]) -> bool {
    record[0] == HANDSHAKE && record[3..5] == [0, 0]
}

type Extensions = Vec<(u16, Vec<u8>)>;

/// A vector with a 16-bit length prefix.
fn vector16(content: &[u8]) -> Vec<u8> {
    let mut out = (content.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(content);
    out
}

fn extension_block(extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut list = Vec::new();
    for (extension_type, data) in extensions {
        list.extend_from_slice(&extension_type.to_be_bytes());
        list.extend_from_slice(&vector16(data));
    }
    vector16(&list)
}

fn client_hello(extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut body = vec![0xFE, 0xFD];
    body.extend_from_slice(&[0x42; 32]);
    body.extend_from_slice(&[0, 0]); // no session id, no cookie
    body.extend_from_slice(&vector16(&[0x13, 0x01, 0xC0, 0x2B]));
    body.extend_from_slice(&[1, 0]); // null compression
    body.extend_from_slice(&extension_block(extensions));
    handshake_record(CLIENT_HELLO, 0, 0, &body)
}

fn server_hello(cipher_suite: [u8; 2], extensions: &[u8]) -> Vec<u8> {
    let mut body = vec![0xFE, 0xFD];
    body.extend_from_slice(&[0x24; 32]);
    body.push(0); // no session id
    body.extend_from_slice(&cipher_suite);
    body.push(0); // null compression
    body.extend_from_slice(extensions);
    handshake_record(SERVER_HELLO, 0, 0, &body)
}

fn public_key(algorithm: &'static Algorithm) -> Vec<u8> {
    let rng = ring::rand::SystemRandom::new();
    EphemeralPrivateKey::generate(algorithm, &rng)
        .and_then(|key| key.compute_public_key())
        .expect("generate key share")
        .as_ref()
        .to_vec()
}

fn key_shares(shares: &[(u16, &'static Algorithm)]) -> Vec<u8> {
    let mut list = Vec::new();
    for &(group, algorithm) in shares {
        list.extend_from_slice(&group.to_be_bytes());
        list.extend_from_slice(&vector16(&public_key(algorithm)));
    }
    vector16(&list)
}

/// The extensions a server needs to answer with a ServerHello.
fn offer(version: Version) -> Extensions {
    let mut extensions = vec![
        (EXT_SUPPORTED_GROUPS, vector16(&GROUP_P256.to_be_bytes())),
        (EXT_SIGNATURE_ALGORITHMS, vector16(&[4, 3])),
    ];
    if version == Version::Dtls13 {
        extensions.push((EXT_SUPPORTED_VERSIONS, vec![2, 0xFE, 0xFC]));
        extensions.push((EXT_KEY_SHARE, key_shares(&[(GROUP_P256, &ECDH_P256)])));
    } else {
        extensions.push((EXT_EXTENDED_MASTER_SECRET, Vec::new()));
    }
    extensions
}

/// `offer` with some extensions added, or replaced if they are already there.
fn offer_with(version: Version, changes: Extensions) -> Extensions {
    let mut extensions = offer(version);
    extensions.retain(|(existing, _)| changes.iter().all(|(changed, _)| changed != existing));
    extensions.extend(changes);
    extensions
}

/// Run `f` for a named input and turn a panic into a failure that names it.
fn assert_no_panic(name: &str, f: impl FnOnce()) {
    assert!(
        catch_unwind(AssertUnwindSafe(f)).is_ok(),
        "the engine must not panic on this input: {name}"
    );
}

#[test]
fn a_record_shorter_than_its_protection_is_dropped() {
    for version in VERSIONS {
        let mut pair = Pair::connected(version);
        pair.exchange("before");

        for length in 0..=24u16 {
            let datagram =
                application_epoch_record(version, 0x4000 + length, &vec![0xA5; length.into()]);
            for endpoint in [&mut pair.client, &mut pair.server] {
                endpoint
                    .dtls
                    .handle_packet(&datagram)
                    .unwrap_or_else(|error| panic!("{version:?}, {length} bytes: {error}"));
            }
        }

        pair.exchange("after");
    }
}

#[test]
fn protected_records_that_arrive_early_do_not_disturb_the_handshake() {
    for version in VERSIONS {
        let mut pair = Pair::new(version);
        pair.connect(|_| {
            let long = application_epoch_record(version, 5, &[0xA5; 40]);
            let short = application_epoch_record(version, 6, &[0xA5; 4]);
            // The same record number twice, as a network that duplicates datagrams
            // delivers it.
            vec![long.clone(), long, short.clone(), short]
        });
        // The genuine records with the same numbers are still accepted.
        for message in 0..8 {
            pair.exchange(&format!("message {message}"));
        }
    }
}

#[test]
fn only_authenticated_application_data_is_delivered() {
    const INJECTED: &[u8] = b"injected, not sent by the peer of this session";

    for version in VERSIONS {
        for epoch in 0..4u8 {
            // Every epoch a record can name, before, during and after the handshake.
            // DTLS 1.3 has both the plaintext header and the two epoch bits of the
            // unified one.
            let extra = |round: u16| {
                let sequence = 0x1000 + round;
                let mut datagrams = vec![record(
                    APPLICATION_DATA,
                    epoch.into(),
                    sequence.into(),
                    INJECTED,
                )];
                if version == Version::Dtls13 {
                    datagrams.push(unified_record(epoch, sequence, INJECTED));
                }
                datagrams
            };

            let mut pair = Pair::new(version);
            pair.connect(extra);
            for round in 100..103 {
                pair.round(&extra(round));
            }
            pair.exchange("genuine");

            for endpoint in [&pair.client, &pair.server] {
                assert_eq!(
                    endpoint.app_data,
                    [b"genuine"],
                    "{version:?}, epoch {epoch}"
                );
            }
        }
    }
}

#[test]
fn plaintext_records_after_the_handshake_do_not_affect_the_session() {
    /// Builds one plaintext record with the given sequence number.
    type BuildRecord = fn(u64) -> Vec<u8>;
    let kinds: [(&str, BuildRecord); 6] = [
        ("ChangeCipherSpec", |sequence| {
            record(CHANGE_CIPHER_SPEC, 0, sequence, &[1])
        }),
        ("fatal alert", |sequence| {
            record(ALERT, 0, sequence, &[2, 40])
        }),
        ("close_notify", |sequence| {
            record(ALERT, 0, sequence, &[1, 0])
        }),
        ("ACK", |sequence| record(ACK, 0, sequence, &[0, 0])),
        ("application data", |sequence| {
            record(APPLICATION_DATA, 0, sequence, b"plaintext")
        }),
        ("handshake message", |sequence| {
            handshake_record(FINISHED, sequence, 50, &[0; 12])
        }),
    ];

    for version in VERSIONS {
        for (name, build) in &kinds {
            let mut pair = Pair::connected(version);
            pair.exchange("before");

            // More than the receive queue holds, so that one entry left behind per
            // record would stop the session.
            for sequence in 0x2000..0x2028 {
                let datagram = build(sequence);
                for endpoint in [&mut pair.client, &mut pair.server] {
                    endpoint
                        .dtls
                        .handle_packet(&datagram)
                        .unwrap_or_else(|error| panic!("{version:?}, {name}: {error}"));
                }
            }

            for message in 0..40 {
                pair.exchange(&format!("message {message}"));
            }
            assert!(
                !pair.client.closed && !pair.server.closed,
                "{version:?}, {name}: the session must stay open"
            );
        }
    }
}

#[test]
fn a_record_larger_than_the_output_buffer_is_dropped() {
    const SMALL_BUFFER: usize = 2048;
    let large = [7u8; 5000];

    for version in VERSIONS {
        let mut pair = Pair::connected(version);
        let queue_both = |client: &mut Endpoint| {
            for message in [&large[..], &b"fits"[..]] {
                client
                    .dtls
                    .send_application_data(message)
                    .expect("send application data");
            }
        };

        // Received: the peer decides how large its records are.
        queue_both(&mut pair.client);
        for datagram in pair.client.poll() {
            pair.server.deliver(&datagram);
        }
        pair.server.poll_into(SMALL_BUFFER);
        assert_eq!(pair.server.app_data, [b"fits"], "{version:?}");

        // Sent.
        queue_both(&mut pair.client);
        assert_eq!(
            pair.client.poll_into(SMALL_BUFFER).len(),
            1,
            "{version:?}: only the datagram that fits is handed out"
        );

        pair.exchange("after");
    }
}

#[test]
fn the_output_buffer_always_fits_a_handshake_datagram() {
    let mtu = config_builder().build().expect("build config").mtu();
    assert_eq!(dtls_output_buf_size_for_test(16_384, 64), OUTPUT_BUFFER);
    for (max_plaintext, record_overhead) in [(0, 0), (1, 64), (1_000, 64)] {
        assert!(dtls_output_buf_size_for_test(max_plaintext, record_overhead) > mtu);
    }
    assert_eq!(dtls_output_buf_size_for_test(usize::MAX, 64), usize::MAX);
}

#[test]
fn a_server_answers_a_client_hello_without_an_earlier_timer_call() {
    for version in VERSIONS {
        for server_version in [version, Version::Auto] {
            let mut server = Endpoint::server(server_version, Instant::now());
            server.deliver(&client_hello(&offer(version)));
            assert_starts_with_server_hello(&server.poll(), &format!("{server_version:?}"));
        }
    }
}

fn assert_starts_with_server_hello(datagrams: &[Vec<u8>], name: &str) {
    let first = datagrams
        .first()
        .unwrap_or_else(|| panic!("{name}: the server must answer the ClientHello"));
    assert!(is_plaintext_handshake(first), "{name}: handshake record");
    assert_eq!(first[13], SERVER_HELLO, "{name}: ServerHello message");
    // The random of a HelloRetryRequest starts with cf 21 ad 74.
    assert_ne!(first[27..31], [0xCF, 0x21, 0xAD, 0x74], "{name}: no retry");
}

#[test]
fn a_client_hello_with_long_but_ordinary_lists_is_accepted() {
    let groups: Vec<u8> = [0x0A0A, GROUP_X25519, GROUP_P256, GROUP_P384, 0x0100, 0x11EC]
        .iter()
        .flat_map(|group: &u16| group.to_be_bytes())
        .collect();
    let signature_algorithms = [8, 4, 4, 3, 8, 7, 5, 3, 8, 5, 8, 6, 4, 1, 5, 1, 6, 1];

    let shares = key_shares(&[
        (GROUP_X25519, &X25519),
        (GROUP_P256, &ECDH_P256),
        (GROUP_P384, &ECDH_P384),
    ]);
    // Two values that are not versions around the three that are.
    let versions = vec![
        10, 0x1A, 0x1A, 0xFE, 0xFC, 0xFE, 0xFD, 0xFE, 0xFF, 0x2A, 0x2A,
    ];
    let lists = vec![
        (EXT_SUPPORTED_GROUPS, vector16(&groups)),
        (EXT_SIGNATURE_ALGORITHMS, vector16(&signature_algorithms)),
    ];

    for (version, more) in [
        (
            Version::Dtls12,
            vec![(EXT_EC_POINT_FORMATS, vec![5, 0, 1, 2, 9, 10])],
        ),
        (
            Version::Dtls13,
            vec![(EXT_KEY_SHARE, shares), (EXT_SUPPORTED_VERSIONS, versions)],
        ),
    ] {
        let extensions = offer_with(version, [lists.clone(), more].concat());

        for server_version in [version, Version::Auto] {
            let name = format!("{version:?} offer to {server_version:?} server");
            let now = Instant::now();
            let mut server = Endpoint::server(server_version, now);
            server.tick(now);
            server.deliver(&client_hello(&extensions));
            assert_starts_with_server_hello(&server.poll(), &name);
        }
    }
}

#[test]
fn a_client_hello_with_malformed_lists_is_refused() {
    let mut cases: Vec<(String, Extensions)> = Vec::new();
    for version in VERSIONS {
        let mut add = |name: &str, extensions: Extensions| {
            cases.push((format!("{version:?} offer, {name}"), extensions));
        };

        for repeated in [
            EXT_SUPPORTED_GROUPS,
            EXT_EC_POINT_FORMATS,
            EXT_SIGNATURE_ALGORITHMS,
            EXT_USE_SRTP,
            EXT_EXTENDED_MASTER_SECRET,
            EXT_SUPPORTED_VERSIONS,
            EXT_COOKIE,
            EXT_KEY_SHARE,
        ] {
            let mut extensions = offer(version);
            extensions.extend(vec![(repeated, Vec::new()); 20]);
            add(&format!("extension {repeated} 20 times"), extensions);
        }

        let repeat = |value: u16, count: usize| value.to_be_bytes().repeat(count);
        for (name, extension_type, data) in [
            (
                "a group repeated",
                EXT_SUPPORTED_GROUPS,
                vector16(&repeat(GROUP_P256, 40)),
            ),
            (
                "an odd group list",
                EXT_SUPPORTED_GROUPS,
                vector16(&[0, 0x17, 0]),
            ),
            (
                "a signature algorithm repeated",
                EXT_SIGNATURE_ALGORITHMS,
                vector16(&repeat(0x0403, 64)),
            ),
            (
                "an odd signature algorithm list",
                EXT_SIGNATURE_ALGORITHMS,
                vector16(&[4, 3, 4]),
            ),
            (
                "a one-byte signature algorithm list",
                EXT_SIGNATURE_ALGORITHMS,
                vector16(&[4]),
            ),
            (
                "an SRTP profile repeated",
                EXT_USE_SRTP,
                [vector16(&repeat(1, 32)), vec![0]].concat(),
            ),
            (
                "a point format repeated",
                EXT_EC_POINT_FORMATS,
                [vec![200], vec![0; 200]].concat(),
            ),
            (
                "a version repeated",
                EXT_SUPPORTED_VERSIONS,
                [vec![200], repeat(0xFEFC, 100)].concat(),
            ),
            (
                "an odd version list",
                EXT_SUPPORTED_VERSIONS,
                vec![3, 0xFE, 0xFC, 0xFE],
            ),
            (
                "a key share repeated",
                EXT_KEY_SHARE,
                key_shares(&[(GROUP_P256, &ECDH_P256); 20]),
            ),
            (
                "a truncated key share",
                EXT_KEY_SHARE,
                vector16(&[0, 0x17, 0, 65, 4]),
            ),
        ] {
            add(name, offer_with(version, vec![(extension_type, data)]));
        }
    }

    for (name, extensions) in &cases {
        let datagram = client_hello(extensions);
        for server_version in [Version::Dtls12, Version::Dtls13, Version::Auto] {
            assert_no_panic(&format!("{name}, {server_version:?} server"), || {
                let now = Instant::now();
                let mut server = Endpoint::server(server_version, now);
                server.tick(now);
                // Whether the list is refused or skipped is up to the extension.
                let _ = server.dtls.handle_packet(&datagram);
                let _ = server.dtls.handle_timeout(now + Duration::from_millis(10));
                server.poll();
            });
        }
    }
}

#[test]
fn a_server_hello_with_malformed_extensions_is_refused() {
    let repeated = |extension_type: u16, data: &[u8]| {
        extension_block(&vec![(extension_type, data.to_vec()); 12])
    };
    let cases: [(&str, Vec<u8>); 7] = [
        ("extended_master_secret repeated", repeated(23, &[])),
        (
            "use_srtp repeated",
            repeated(EXT_USE_SRTP, &[0, 2, 0, 1, 0]),
        ),
        (
            "supported_versions repeated",
            repeated(EXT_SUPPORTED_VERSIONS, &[0xFE, 0xFC]),
        ),
        ("key_share repeated", repeated(EXT_KEY_SHARE, &[0, 0x17])),
        // The extension declares two bytes, but the message ends before them.
        (
            "supported_versions cut off",
            vec![0, 4, 0, EXT_SUPPORTED_VERSIONS as u8, 0, 2],
        ),
        (
            "supported_versions cut off after one byte",
            vec![0, 5, 0, EXT_SUPPORTED_VERSIONS as u8, 0, 2, 0xFE],
        ),
        ("extension block cut off", vec![0, 40, 0, 23, 0, 0]),
    ];

    for (name, extensions) in &cases {
        for (client_version, suite) in [
            (Version::Dtls12, [0xC0, 0x2B]),
            (Version::Dtls13, [0x13, 0x01]),
            (Version::Auto, [0xC0, 0x2B]),
            (Version::Auto, [0x13, 0x01]),
        ] {
            assert_no_panic(&format!("{name}, {client_version:?} client"), || {
                let now = Instant::now();
                let mut client = Endpoint::client(client_version, now);
                client.tick(now);
                client.poll();
                let _ = client.dtls.handle_packet(&server_hello(suite, extensions));
                // The instance stays usable, whatever the answer was.
                let _ = client.dtls.handle_timeout(now + Duration::from_millis(10));
                client.poll();
            });
        }
    }
}

#[test]
fn an_auto_client_still_connects_after_a_cut_off_server_hello() {
    for version in VERSIONS {
        let mut pair = Pair::new(version);
        pair.client = Endpoint::client(Version::Auto, pair.now);
        pair.client.tick(pair.now);

        let cut_off = server_hello([0x13, 0x01], &[0, 4, 0, EXT_SUPPORTED_VERSIONS as u8, 0, 2]);
        pair.client
            .dtls
            .handle_packet(&cut_off)
            .expect("wait for an answer that tells the version");

        pair.connect(|_| Vec::new());
        pair.exchange("connected");
    }
}

#[test]
fn a_certificate_request_with_long_lists_is_refused() {
    let types = |list: &[u8]| [vec![list.len() as u8], list.to_vec()].concat();
    let algorithms = |count: usize| vector16(&[4, 3].repeat(count));
    let authorities = |count: usize| vector16(&[0, 2, 0x30, 0].repeat(count));
    let cases = [
        (
            "certificate types",
            [types(&[64; 200]), algorithms(1), authorities(0)].concat(),
        ),
        (
            "signature algorithms",
            [types(&[64]), algorithms(200), authorities(0)].concat(),
        ),
        (
            "certificate authorities",
            [types(&[64]), algorithms(1), authorities(200)].concat(),
        ),
    ];

    for (name, body) in &cases {
        assert_no_panic(name, || {
            let mut pair = Pair::new(Version::Dtls12);
            pair.client.tick(pair.now);
            pair.server.tick(pair.now);
            for datagram in pair.client.poll() {
                pair.server.deliver(&datagram);
            }

            let mut rewritten = 0;
            for datagram in pair.server.poll() {
                for mut record in split_records(&datagram) {
                    if is_plaintext_handshake(&record) && record[13] == CERTIFICATE_REQUEST {
                        let sequence = u16::from_be_bytes([record[9], record[10]]);
                        let message_seq = u16::from_be_bytes([record[17], record[18]]);
                        record = handshake_record(
                            CERTIFICATE_REQUEST,
                            sequence.into(),
                            message_seq,
                            body,
                        );
                        rewritten += 1;
                    }
                    let _ = pair.client.dtls.handle_packet(&record);
                }
            }
            assert_eq!(rewritten, 1, "the server asks for a client certificate");
            pair.client.poll();
        });
    }
}

#[test]
fn fragments_of_different_messages_can_be_interleaved() {
    let now = Instant::now();
    let config = Arc::new(config_builder().mtu(200).build().expect("build config"));
    let endpoint = |is_client| {
        Endpoint::new(
            Version::Dtls12,
            is_client,
            config.clone(),
            certificate_chain(1),
            now,
        )
    };
    let (mut client, mut server) = (endpoint(true), endpoint(false));

    let mut swapped = 0;
    for round in 0..20 {
        let round_start = now + Duration::from_millis(10 * round);
        client.tick(round_start);
        server.tick(round_start);
        let from_client = client.poll();
        let from_server = server.poll();
        for datagram in &from_client {
            server.deliver(datagram);
        }

        // Deliver the server's messages in one datagram in which the last fragment
        // of a message trades places with the first one of the next message.
        let mut records: Vec<Vec<u8>> = from_server
            .iter()
            .flat_map(|datagram| split_records(datagram))
            .collect();
        if records.iter().all(|record| is_plaintext_handshake(record)) {
            assert!(records.len() <= 16, "one datagram holds 16 records");
            let mut at = 1;
            while at < records.len() {
                let is_later_fragment = records[at - 1][19..22] != [0, 0, 0];
                let is_other_message = records[at - 1][17..19] != records[at][17..19];
                if is_later_fragment && is_other_message {
                    records.swap(at - 1, at);
                    swapped += 1;
                    at += 1;
                }
                at += 1;
            }
            if !records.is_empty() {
                client.deliver(&records.concat());
            }
        } else {
            for record in &records {
                client.deliver(record);
            }
        }
    }

    assert!(swapped > 0, "the server's certificate must be fragmented");
    assert!(client.connected && server.connected);
}

#[test]
fn a_long_certificate_chain_is_sent_in_as_many_records_as_it_needs() {
    for version in VERSIONS {
        let now = Instant::now();
        let config = Arc::new(
            config_builder()
                .mtu(200)
                .max_queue_rx(100)
                .max_queue_tx(100)
                .build()
                .expect("build config"),
        );
        let mut pair = Pair::new(version);
        pair.client = Endpoint::new(version, true, config.clone(), certificate_chain(1), now);
        pair.server = Endpoint::new(version, false, config, certificate_chain(9), now);
        pair.connect(|_| Vec::new());
        pair.exchange("connected");
    }
}

/// A DTLS 1.2 pair in which only the server has completed the handshake.
fn pair_without_the_final_flight() -> Pair {
    let mut pair = Pair::new(Version::Dtls12);
    for _ in 0..40 {
        if pair.server.connected {
            break;
        }
        pair.client.tick(pair.now);
        pair.server.tick(pair.now);
        for datagram in pair.client.poll() {
            pair.server.deliver(&datagram);
        }
        let from_server = pair.server.poll();
        // Everything arrives except the flight that completes the handshake.
        if !pair.server.connected {
            for datagram in from_server {
                pair.client.deliver(&datagram);
            }
        }
        pair.now += Duration::from_millis(10);
    }
    assert!(pair.server.connected && !pair.client.connected);
    pair
}

#[test]
fn a_server_resends_its_lost_final_flight() {
    let mut pair = pair_without_the_final_flight();

    // The client repeats its own flight, starting with a plaintext message.
    pair.now += Duration::from_secs(5);
    pair.connect(|_| Vec::new());
    pair.exchange("connected");
}

/// A DTLS 1.3 pair in which only the client has completed the handshake.
fn pair_without_the_last_client_flight(mut pair: Pair) -> Pair {
    pair.client.tick(pair.now);
    pair.server.tick(pair.now);
    for datagram in pair.client.poll() {
        pair.server.deliver(&datagram);
    }
    for datagram in pair.server.poll() {
        pair.client.deliver(&datagram);
    }
    assert!(!pair.client.poll().is_empty(), "the flight that is lost");
    assert!(pair.client.connected && !pair.server.connected);
    pair
}

#[test]
fn application_data_that_arrives_early_does_not_block_the_end_of_the_handshake() {
    // More than the receive queue holds.
    const MESSAGES: usize = 40;

    for version in VERSIONS {
        println!("{version:?}");
        let mut pair = match version {
            Version::Dtls13 => pair_without_the_last_client_flight(Pair::new(version)),
            _ => pair_without_the_final_flight(),
        };
        let (connected, waiting) = if version == Version::Dtls13 {
            (&mut pair.client, &mut pair.server)
        } else {
            (&mut pair.server, &mut pair.client)
        };
        for _ in 0..MESSAGES {
            waiting.deliver(&seal(connected, b"early"));
        }
        waiting.poll();
        assert!(!waiting.connected && waiting.app_data.is_empty());

        // The lost flight is sent again, and nothing else is lost.
        pair.run_until(pair.now + RECOVERY, &mut |_, _| {});
        let waiting = if version == Version::Dtls13 {
            &pair.server
        } else {
            &pair.client
        };
        assert!(
            waiting.connected,
            "{version:?}: the handshake must complete"
        );
        let delivered = waiting.app_data.len();
        assert!(
            delivered > 20,
            "{version:?}: {delivered} messages were kept"
        );
        pair.exchange_without_timers("connected");
    }
}

#[test]
fn a_repeated_handshake_message_is_not_answered_after_the_handshake() {
    for version in VERSIONS {
        let mut pair = Pair::connected(version);
        // The server knows from this that the client has completed as well.
        pair.exchange("connected");

        let handshake: Vec<Vec<u8>> = pair
            .sent_by_client
            .iter()
            .filter(|datagram| is_plaintext_handshake(datagram))
            .cloned()
            .collect();
        assert!(!handshake.is_empty());
        pair.server.poll();
        for datagram in handshake.iter().cycle().take(20) {
            pair.server.deliver(datagram);
        }
        assert_eq!(
            pair.server.poll(),
            Vec::<Vec<u8>>::new(),
            "{version:?}: a stale message must not cause a retransmission"
        );
        pair.exchange("after");
    }
}

#[test]
fn a_server_keeps_answering_a_client_that_misses_its_final_flight() {
    let mut pair = pair_without_the_final_flight();
    let mut answer = Vec::new();
    for attempt in 1..=3 {
        pair.now += Duration::from_secs(8);
        pair.client.tick(pair.now);
        pair.server.tick(pair.now);
        for datagram in pair.client.poll() {
            pair.server.deliver(&datagram);
        }
        answer = pair.server.poll();
        assert!(!answer.is_empty(), "attempt {attempt} must be answered");
        pair.server.tick(pair.now);
    }

    // Only the last answer arrives.
    for datagram in &answer {
        pair.client.deliver(datagram);
    }
    pair.connect(|_| Vec::new());
    pair.exchange("connected");
}

#[test]
fn a_repeated_client_hello_is_answered_once_until_a_timer_runs_out() {
    for version in VERSIONS {
        let mut pair = Pair::new(version);
        pair.client.tick(pair.now);
        pair.server.tick(pair.now);
        let hello = pair.client.poll();
        for datagram in &hello {
            pair.server.deliver(datagram);
        }
        assert!(!pair.server.poll().is_empty());
        pair.server.tick(pair.now);

        let mut answers = 0;
        for _ in 0..20 {
            for datagram in &hello {
                pair.server.deliver(datagram);
            }
            answers += usize::from(!pair.server.poll().is_empty());
            pair.server.tick(pair.now);
        }
        assert_eq!(answers, 1, "{version:?}");

        // The server still repeats its flight when its own timer runs out.
        pair.server.tick(pair.now + Duration::from_secs(5));
        assert!(!pair.server.poll().is_empty(), "{version:?}");
    }
}

#[test]
fn a_gap_in_a_flight_does_not_spin_the_timers() {
    const LOST: usize = 1;

    let config = config_builder().mtu(220);
    let mut pair = Pair::with_config(Version::Dtls13, Version::Dtls13, config);
    let mut sent_by_server = 0;
    // `run_until` checks that time passes between the timer calls.
    pair.connect_over(&mut |side, flight: &mut Vec<Vec<u8>>| {
        if side == Side::Server {
            if sent_by_server == 0 {
                assert!(
                    flight.len() > LOST + 1,
                    "the flight continues after the gap"
                );
                flight.remove(LOST);
            }
            sent_by_server += 1;
        }
    });
}

#[test]
fn messages_far_ahead_of_the_handshake_do_not_block_it() {
    // More than the receive queue holds, and further ahead than any flight.
    let far_ahead: Vec<Vec<u8>> = (0..40)
        .map(|index: u16| handshake_record(CERTIFICATE, index.into(), 100 + index, &[0; 10]))
        .collect();

    for (client_version, server_version) in [
        (Version::Dtls12, Version::Dtls12),
        (Version::Dtls13, Version::Dtls13),
        (Version::Dtls12, Version::Auto),
        (Version::Dtls13, Version::Auto),
    ] {
        let mut pair = Pair::new(client_version);
        pair.server = Endpoint::server(server_version, pair.now);
        pair.connect(|round| {
            if round == 0 {
                far_ahead.clone()
            } else {
                Vec::new()
            }
        });
        pair.exchange("connected");
    }
}

#[test]
fn a_full_receive_queue_makes_room_for_the_client_hello() {
    // Pieces of the message after the ClientHello.
    let next_message: Vec<Vec<u8>> = (0..40)
        .map(|index: u16| {
            let mut fragment = vec![CERTIFICATE, 0, 0x10, 0, 0, 1, 0];
            fragment.extend_from_slice(&(index * 10).to_be_bytes());
            fragment.extend_from_slice(&[0, 0, 10]);
            fragment.extend_from_slice(&[0; 10]);
            record(HANDSHAKE, 0, index.into(), &fragment)
        })
        .collect();
    let change_cipher_spec: Vec<Vec<u8>> = (0..40)
        .map(|index| record(CHANGE_CIPHER_SPEC, 0, index, &[1]))
        .collect();

    for (server_version, early) in [
        (Version::Dtls12, &next_message),
        (Version::Dtls12, &change_cipher_spec),
        (Version::Auto, &change_cipher_spec),
    ] {
        let mut pair = Pair::new(Version::Dtls12);
        // This server asks for a cookie, and then starts with an empty queue.
        let config = Arc::new(Config::builder().build().expect("build config"));
        pair.server = Endpoint::new(
            server_version,
            false,
            config,
            certificate_chain(1),
            pair.now,
        );
        pair.server.tick(pair.now);
        for datagram in early {
            pair.server.deliver(datagram);
        }
        assert!(pair.server.poll().is_empty());

        pair.connect(|_| Vec::new());
        pair.exchange("connected");
    }
}

/// Send one message and return the datagram that carries it.
fn seal(endpoint: &mut Endpoint, message: &[u8]) -> Vec<u8> {
    endpoint
        .dtls
        .send_application_data(message)
        .expect("send application data");
    let datagrams = endpoint.poll();
    assert_eq!(datagrams.len(), 1, "one datagram per message");
    datagrams.concat()
}

#[test]
fn a_datagram_is_not_read_past_its_fourth_forged_record() {
    for version in VERSIONS {
        let mut pair = Pair::connected(version);
        pair.exchange("before");

        for (forged, reads_the_last_record) in [(3, true), (4, false)] {
            let mut datagram = seal(&mut pair.client, b"first");
            for _ in 0..forged {
                let mut record = seal(&mut pair.client, b"forged");
                *record.last_mut().expect("authentication tag") ^= 1;
                datagram.extend_from_slice(&record);
            }
            datagram.extend_from_slice(&seal(&mut pair.client, b"last"));

            let earlier = pair.server.app_data.len();
            pair.server
                .dtls
                .handle_packet(&datagram)
                .unwrap_or_else(|error| panic!("{version:?}, {forged} forged: {error}"));
            pair.server.poll();
            let mut expected = vec![&b"first"[..]];
            if reads_the_last_record {
                expected.push(b"last");
            }
            assert_eq!(
                pair.server.app_data[earlier..],
                expected,
                "{version:?}, {forged} forged"
            );
        }

        pair.exchange("after");
    }
}

#[test]
fn a_damaged_client_hello_gives_way_to_its_retransmission() {
    use Version::{Auto, Dtls12, Dtls13};

    let chain = certificate_chain(1);
    for (client_version, server_version) in [
        (Dtls12, Dtls12),
        (Dtls13, Dtls13),
        (Dtls12, Auto),
        (Dtls13, Auto),
        (Auto, Dtls12),
        (Auto, Dtls13),
        (Auto, Auto),
    ] {
        for use_cookie in [false, true] {
            // Damage the length of the session id, or of the list in an extension.
            for damaged in [
                None,
                Some(EXT_SUPPORTED_GROUPS),
                Some(EXT_SIGNATURE_ALGORITHMS),
                Some(EXT_USE_SRTP),
                Some(EXT_SUPPORTED_VERSIONS),
                Some(EXT_COOKIE),
                Some(EXT_KEY_SHARE),
            ] {
                let name = format!(
                    "{client_version:?} to {server_version:?}, cookie {use_cookie}, {damaged:?}"
                );
                let is_dtls12 = client_version == Dtls12 || server_version == Dtls12;
                if is_dtls12
                    && matches!(
                        damaged,
                        Some(EXT_SUPPORTED_VERSIONS | EXT_COOKIE | EXT_KEY_SHARE)
                    )
                {
                    // Not in the hello, or not read by a DTLS 1.2 server.
                    continue;
                }
                if damaged.is_none() && server_version == Auto && !is_dtls12 && !use_cookie {
                    // A first hello that DTLS 1.3 cannot parse selects DTLS 1.2.
                    continue;
                }

                let now = Instant::now();
                let builder = Config::builder().use_server_cookie(use_cookie);
                let config = Arc::new(builder.build().expect("build config"));
                let endpoint = |version, is_client| {
                    Endpoint::new(version, is_client, config.clone(), chain.clone(), now)
                };
                let mut pair = Pair {
                    client: endpoint(client_version, true),
                    server: endpoint(server_version, false),
                    now,
                    sent_by_client: Vec::new(),
                };
                pair.client.tick(now);
                pair.server.tick(now);
                pair.server.poll();
                let mut hello = pair.client.poll();
                if use_cookie {
                    for datagram in &hello {
                        pair.server.deliver(datagram);
                    }
                    for datagram in pair.server.poll() {
                        pair.client.deliver(&datagram);
                    }
                    hello = pair.client.poll();
                }
                assert_eq!(hello.len(), 1, "{name}: one datagram holds the hello");
                let hello = hello.concat();
                assert_eq!(hello[13], CLIENT_HELLO, "{name}");

                let at = match damaged {
                    None => HELLO_SESSION_ID,
                    Some(extension) => match extension_payload(&hello, extension) {
                        Some(at) => at,
                        None => {
                            assert!(extension == EXT_COOKIE && !use_cookie, "{name}: missing");
                            continue;
                        }
                    },
                };
                let mut copy = hello.clone();
                copy[at] = 0xFF;
                pair.server.deliver(&copy);
                assert!(pair.server.poll().is_empty(), "{name}: no answer");

                pair.server.deliver(&hello);
                pair.connect(|_| Vec::new());
                pair.exchange(&name);
            }
        }
    }
}

#[test]
fn a_damaged_server_hello_gives_way_to_its_retransmission() {
    // Damage the length of the session id, or a length in an extension. A
    // DTLS 1.3 server that asks for a cookie does so in a HelloRetryRequest.
    for (client, version, use_cookie, damaged) in [
        (Version::Dtls12, false, None),
        (Version::Dtls12, false, Some((EXT_USE_SRTP, 0))),
        (Version::Dtls13, false, None),
        (Version::Dtls13, false, Some((EXT_KEY_SHARE, 2))),
        (Version::Dtls13, true, None),
        (Version::Dtls13, true, Some((EXT_COOKIE, 0))),
    ]
    .into_iter()
    .flat_map(|case| [(case.0, case), (Version::Auto, case)])
    .map(|(client, (version, use_cookie, damaged))| (client, version, use_cookie, damaged))
    {
        let name = format!("{client:?} to {version:?}, cookie {use_cookie}, {damaged:?}");
        let config = Config::builder().use_server_cookie(use_cookie);
        let mut pair = Pair::with_config(client, version, config);
        pair.client.tick(pair.now);
        pair.server.tick(pair.now);
        for datagram in pair.client.poll() {
            pair.server.deliver(&datagram);
        }

        let flight = pair.server.poll();
        assert_eq!(flight[0][13], SERVER_HELLO, "{name}");
        let at = match damaged {
            None => HELLO_SESSION_ID,
            Some((extension, length_at)) => {
                extension_payload(&flight[0], extension).expect("find the extension") + length_at
            }
        };
        let mut copy = flight.clone();
        copy[0][at] = 0xFF;
        for datagram in &copy {
            pair.client.deliver(datagram);
        }
        assert!(pair.client.poll().is_empty(), "{name}: no answer");

        for datagram in &flight {
            pair.client.deliver(datagram);
        }
        pair.connect(|_| Vec::new());
        pair.exchange(&name);
    }
}

/// Where the body of a message has a length that makes it unreadable when damaged.
fn length_in_body(msg_type: u8) -> Option<usize> {
    match msg_type {
        CERTIFICATE | CERTIFICATE_REQUEST | CLIENT_KEY_EXCHANGE => Some(0),
        CERTIFICATE_VERIFY => Some(2),
        SERVER_KEY_EXCHANGE => Some(3),
        SERVER_HELLO => Some(34),
        _ => None,
    }
}

/// One datagram with these records. `in_one_record` puts the plaintext messages at
/// its start into a single record, as some peers do.
fn flight_datagram(records: &[Vec<u8>], in_one_record: bool) -> Vec<u8> {
    if !in_one_record {
        return records.concat();
    }
    let messages = records
        .iter()
        .take_while(|record| is_plaintext_handshake(record))
        .count();
    let (messages, others) = records.split_at(messages);
    let fragments: Vec<&[u8]> = messages.iter().map(|record| &record[13..]).collect();
    let mut datagram = record(HANDSHAKE, 0, 0, &fragments.concat());
    datagram.extend_from_slice(&others.concat());
    datagram
}

/// A DTLS 1.2 pair and the records of the flight with which this side answers the
/// other's hello.
fn pair_and_flight(sender: Side) -> (Pair, Vec<Vec<u8>>) {
    let mut pair = Pair::new(Version::Dtls12);
    pair.client.tick(pair.now);
    pair.server.tick(pair.now);
    for datagram in pair.client.poll() {
        pair.server.deliver(&datagram);
    }
    let mut flight = pair.server.poll();
    if sender == Side::Client {
        for datagram in &flight {
            pair.client.deliver(datagram);
        }
        flight = pair.client.poll();
    }
    assert_eq!(flight.len(), 1, "one datagram holds the flight");
    let records = split_records(&flight[0]);
    (pair, records)
}

#[test]
fn only_the_damaged_message_has_to_be_sent_again() {
    for (sender, in_one_record) in [
        (Side::Server, false),
        (Side::Server, true),
        (Side::Client, false),
        (Side::Client, true),
    ] {
        let mut damaged_messages = 0;
        for position in 0.. {
            let (mut pair, records) = pair_and_flight(sender);
            if position == records.len() {
                break;
            }
            let (before, rest) = records.split_at(position);
            let genuine = &rest[0];
            if !is_plaintext_handshake(genuine) {
                continue;
            }
            let msg_type = genuine[13];
            let Some(at) = length_in_body(msg_type) else {
                continue;
            };
            damaged_messages += 1;
            let name =
                format!("message {msg_type} from the {sender:?}, in one record: {in_one_record}");
            println!("{name}");

            // The damaged message is the first one of its datagram.
            let mut copy = rest.to_vec();
            copy[0][13 + 12 + at] = 0xFF;
            let receiver = match sender {
                Side::Client => &mut pair.server,
                Side::Server => &mut pair.client,
            };
            if !before.is_empty() {
                receiver.deliver(&flight_datagram(before, in_one_record));
            }
            receiver.deliver(&flight_datagram(&copy, in_one_record));
            assert!(receiver.poll().is_empty(), "{name}: no answer");

            // It arrives again without the messages behind it.
            receiver.deliver(genuine);
            assert!(!receiver.poll().is_empty(), "{name}: the flight is there");
        }
        assert!(damaged_messages > 1, "{sender:?}");
    }
}

#[test]
fn protected_messages_behind_a_damaged_server_hello_are_kept() {
    let mut pair = Pair::new(Version::Dtls13);
    pair.client.tick(pair.now);
    pair.server.tick(pair.now);
    for datagram in pair.client.poll() {
        pair.server.deliver(&datagram);
    }
    let flight = pair.server.poll();
    let hello = flight[0].clone();
    assert_eq!(hello[13], SERVER_HELLO);
    let hello_end = 13 + usize::from(u16::from_be_bytes([hello[11], hello[12]]));
    assert!(
        hello.len() > hello_end,
        "protected records share its datagram"
    );

    let mut copy = flight.clone();
    copy[0][HELLO_SESSION_ID] = 0xFF;
    for datagram in &copy {
        pair.client.deliver(datagram);
    }
    pair.client.poll();
    assert!(!pair.client.connected);

    pair.client.deliver(&hello[..hello_end]);
    pair.client.poll();
    assert!(pair.client.connected, "nothing but the hello was missing");
}

#[test]
fn a_damaged_message_gives_way_to_its_retransmission_anywhere_in_a_flight() {
    for (sender, in_one_record, expected) in [
        (Side::Server, false, SERVER_KEY_EXCHANGE),
        (Side::Server, true, SERVER_KEY_EXCHANGE),
        (Side::Client, false, CLIENT_KEY_EXCHANGE),
        (Side::Client, true, CLIENT_KEY_EXCHANGE),
    ] {
        let mut damaged_types = Vec::new();
        for position in 0.. {
            let (mut pair, records) = pair_and_flight(sender);
            let Some(damaged) = records.get(position) else {
                break;
            };
            if !is_plaintext_handshake(damaged) {
                continue;
            }
            let msg_type = damaged[13];
            let Some(at) = length_in_body(msg_type) else {
                continue;
            };
            damaged_types.push(msg_type);
            let name =
                format!("message {msg_type} from the {sender:?}, in one record: {in_one_record}");

            let mut copy = records.clone();
            copy[position][13 + 12 + at] = 0xFF;
            let receiver = match sender {
                Side::Client => &mut pair.server,
                Side::Server => &mut pair.client,
            };
            receiver.deliver(&flight_datagram(&copy, in_one_record));
            assert!(receiver.poll().is_empty(), "{name}: no answer");

            receiver.deliver(&flight_datagram(&records, in_one_record));
            pair.connect(|_| Vec::new());
            pair.exchange(&name);
        }
        assert!(damaged_types.contains(&expected), "{damaged_types:?}");
    }
}

#[test]
fn a_client_refuses_a_key_exchange_group_it_did_not_offer() {
    let now = Instant::now();
    let endpoint = |is_client, group| {
        let builder = config_builder().kx_groups(&[group]);
        let config = Arc::new(builder.build().expect("build config"));
        let chain = certificate_chain(1);
        Endpoint::new(Version::Dtls12, is_client, config, chain, now)
    };
    let mut client = endpoint(true, NamedGroup::Secp256r1);
    let mut server = endpoint(false, NamedGroup::Secp384r1);
    client.tick(now);
    server.tick(now);

    // The server only answers an offer of the group it supports.
    let mut hello = client.poll().concat();
    let groups = extension_payload(&hello, EXT_SUPPORTED_GROUPS).expect("find the groups");
    assert_eq!(hello[groups..groups + 4], [0, 2, 0, 0x17]);
    hello[groups + 3] = 0x18;
    server.deliver(&hello);

    let mut errors = Vec::new();
    for datagram in server.poll() {
        if let Err(error) = client.dtls.handle_packet(&datagram) {
            errors.push(error.to_string());
        }
    }
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("group not offered"), "{errors:?}");

    let _ = client.dtls.handle_timeout(now + Duration::from_millis(10));
    for datagram in client.poll() {
        for record in split_records(&datagram) {
            assert_ne!(record[13], CLIENT_KEY_EXCHANGE, "no key exchange follows");
        }
    }
}

#[test]
fn a_psk_client_connects_without_key_exchange_groups() {
    struct FixedKey;

    impl PskResolver for FixedKey {
        fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
            Some(b"0123456789abcdef".to_vec())
        }
    }

    let now = Instant::now();
    let endpoint = |builder: ConfigBuilder, is_client| {
        let config = builder
            .dtls12_cipher_suites(&[Dtls12CipherSuite::PSK_AES128_CCM_8])
            .dtls13_cipher_suites(&[])
            .kx_groups(&[])
            .build()
            .expect("build config");
        Endpoint::from_dtls(Dtls::new_12_psk(Arc::new(config), now), is_client)
    };
    let client = config_builder().with_psk_client(b"identity".to_vec(), Arc::new(FixedKey));
    let server = config_builder().with_psk_server(None, Arc::new(FixedKey));
    let mut pair = Pair {
        client: endpoint(client, true),
        server: endpoint(server, false),
        now,
        sent_by_client: Vec::new(),
    };
    pair.connect(|_| Vec::new());
    pair.exchange("connected");
}

/// A network that loses one flight and counts them all.
fn lose_flight(lost: usize, flights: &Cell<usize>) -> impl FnMut(Side, &mut Vec<Vec<u8>>) {
    move |_, flight| {
        if flights.get() == lost {
            flight.clear();
        }
        flights.set(flights.get() + 1);
    }
}

/// A network that loses one datagram and counts them all.
fn lose_datagram(lost: usize, datagrams: &Cell<usize>) -> impl FnMut(Side, &mut Vec<Vec<u8>>) {
    move |_, flight| {
        let first = datagrams.get();
        datagrams.set(first + flight.len());
        if (first..datagrams.get()).contains(&lost) {
            flight.remove(lost - first);
        }
    }
}

#[test]
fn a_session_outlives_the_handshake_deadline() {
    for (client, server) in ENDPOINTS {
        println!("{client:?} to {server:?}");
        let mut pair = Pair::with_config(client, server, config_builder());
        pair.connect_over(&mut |_, _| {});

        let (client_deadline, server_deadline) = pair.settle(&mut |_, _| {});
        assert!(
            client_deadline.min(server_deadline) > pair.now + LONG_AFTER,
            "no timer is left"
        );
    }
}

#[test]
fn a_handshake_recovers_from_the_loss_of_any_one_flight() {
    for (client, server) in ENDPOINTS {
        for (cookie, client_auth) in [(false, true), (true, false)] {
            for lost in 0.. {
                println!("{client:?} to {server:?}, cookie {cookie}: flight {lost} is lost");
                let config = config_builder()
                    .use_server_cookie(cookie)
                    .require_client_certificate(client_auth);
                let mut pair = Pair::with_config(client, server, config);
                let flights = Cell::new(0);
                pair.connect_over(&mut lose_flight(lost, &flights));
                if flights.get() <= lost {
                    assert!(lost >= 4, "a handshake has at least four flights");
                    break;
                }
            }
        }
    }
}

#[test]
fn a_handshake_recovers_from_the_loss_of_any_one_datagram() {
    for (client, server) in ENDPOINTS {
        for lost in 0.. {
            println!("{client:?} to {server:?}: datagram {lost} is lost");
            let mut pair = Pair::with_config(client, server, config_builder().mtu(220));
            let datagrams = Cell::new(0);
            pair.connect_over(&mut lose_datagram(lost, &datagrams));
            if datagrams.get() <= lost {
                assert!(lost > 6, "the flights must be split at this MTU");
                break;
            }
        }
    }
}

/// What an auto-sensing client can meet: a version, and whether the server asks for a
/// cookie. With DTLS 1.3 it does so in a HelloRetryRequest.
const SERVERS: [(Version, bool); 5] = [
    (Version::Dtls12, false),
    (Version::Dtls12, true),
    (Version::Dtls13, false),
    (Version::Dtls13, true),
    (Version::Auto, false),
];

/// An auto-sensing client and a server that splits its messages, a ServerHello too,
/// into very small datagrams.
fn auto_client_and_splitting_server(server: Version, cookie: bool) -> Pair {
    let mut pair = Pair::with_config(Version::Auto, server, config_builder());
    // At this MTU a DTLS 1.3 flight is longer than the default queue.
    let config = config_builder()
        .use_server_cookie(cookie)
        .mtu(100)
        .max_queue_tx(100);
    let config = Arc::new(config.build().expect("build config"));
    pair.server = Endpoint::new(server, false, config, certificate_chain(1), pair.now);
    pair
}

#[test]
fn an_auto_client_connects_when_the_first_answer_arrives_out_of_order() {
    for (server, cookie) in SERVERS {
        for first in 0_usize.. {
            println!("{server:?}, cookie {cookie}: datagram {first} arrives first");
            let mut pair = auto_client_and_splitting_server(server, cookie);
            let mut parts = 0;
            pair.connect_over(&mut |side, flight: &mut Vec<Vec<u8>>| {
                if side == Side::Server && parts == 0 {
                    parts = flight.len();
                    flight.rotate_left(first.min(parts - 1));
                }
            });
            if first + 1 >= parts {
                // A HelloVerifyRequest is too short to be split.
                assert!(parts > 1 || (server, cookie) == (Version::Dtls12, true));
                break;
            }
        }
    }
}

#[test]
fn an_auto_client_recovers_from_the_loss_of_a_part_of_the_first_answer() {
    for (server, cookie) in SERVERS {
        for lost in 0.. {
            println!("{server:?}, cookie {cookie}: datagram {lost} is lost");
            let mut pair = auto_client_and_splitting_server(server, cookie);
            let datagrams = Cell::new(0);
            pair.connect_over(&mut lose_datagram(lost, &datagrams));
            if datagrams.get() <= lost {
                break;
            }
        }
    }
}

/// Split the message at the start of a datagram after `at` bytes of its body. What
/// follows it stays with the second part.
fn split_first_message(datagram: &[u8], at: usize) -> [Vec<u8>; 2] {
    let end = 13 + usize::from(u16::from_be_bytes([datagram[11], datagram[12]]));
    let (header, body) = datagram[13..end].split_at(12);
    let part = |offset: usize, body: &[u8]| {
        let mut fragment = header[..6].to_vec();
        for number in [offset, body.len()] {
            fragment.extend_from_slice(&(number as u32).to_be_bytes()[1..]);
        }
        fragment.extend_from_slice(body);
        record(HANDSHAKE, 0, 0, &fragment)
    };
    let mut second = part(at, &body[at..]);
    second.extend_from_slice(&datagram[end..]);
    [part(0, &body[..at]), second]
}

/// A pair, the server's hello and what the server sends behind it.
fn pair_and_server_flight(version: Version) -> (Pair, Vec<u8>, Vec<u8>, Vec<Vec<u8>>) {
    let mut pair = Pair::new(version);
    pair.client.tick(pair.now);
    pair.server.tick(pair.now);
    for datagram in pair.client.poll() {
        pair.server.deliver(&datagram);
    }
    let mut flight = pair.server.poll();
    let mut hello = flight.remove(0);
    assert_eq!(hello[13], SERVER_HELLO);
    let behind = hello.split_off(13 + usize::from(u16::from_be_bytes([hello[11], hello[12]])));
    assert!(!behind.is_empty(), "other messages share its datagram");
    (pair, hello, behind, flight)
}

/// Check that the client has the server's whole flight, without another timer.
fn assert_client_completes(pair: &mut Pair, name: &str) {
    for datagram in pair.client.poll() {
        pair.server.deliver(&datagram);
    }
    pair.server.poll();
    assert!(pair.server.connected, "{name}: the client misses something");
}

#[test]
fn a_flight_can_be_divided_in_another_way_when_it_is_sent_again() {
    for version in VERSIONS {
        for (name, divide) in [
            (
                "one datagram",
                (|hello| vec![split_first_message(hello, 10).concat()])
                    as fn(&[u8]) -> Vec<Vec<u8>>,
            ),
            ("a longer first part", |hello| {
                split_first_message(hello, 20).to_vec()
            }),
            ("a shorter first part", |hello| {
                split_first_message(hello, 5).to_vec()
            }),
            ("no parts", |hello| vec![hello.to_vec()]),
        ] {
            let name = format!("{version:?}, {name}");
            println!("{name}");
            let (mut pair, hello, behind, others) = pair_and_server_flight(version);

            // Only the start of the first transmission arrives.
            pair.client.deliver(&split_first_message(&hello, 10)[0]);
            assert!(pair.client.poll().is_empty(), "{name}: no answer");

            for datagram in divide(&[hello, behind].concat()).iter().chain(&others) {
                pair.client.deliver(datagram);
            }
            assert_client_completes(&mut pair, &name);
        }
    }
}

#[test]
fn a_message_that_was_used_does_not_take_the_ones_behind_it_with_it() {
    for version in VERSIONS {
        let (mut pair, hello, behind, others) = pair_and_server_flight(version);
        pair.client.deliver(&hello);
        pair.client.poll();

        pair.client.deliver(&[hello, behind].concat());
        for datagram in &others {
            pair.client.deliver(datagram);
        }
        assert_client_completes(&mut pair, &format!("{version:?}"));
    }
}

#[test]
fn repeated_datagrams_do_not_fill_the_receive_queue() {
    // More than the receive queue holds.
    const REPETITIONS: usize = 40;

    for version in VERSIONS {
        let (mut pair, hello, behind, others) = pair_and_server_flight(version);
        let [start, end] = split_first_message(&hello, 10);
        for _ in 0..REPETITIONS {
            pair.client.deliver(&[&start[..], &behind].concat());
        }
        for datagram in &others {
            pair.client.deliver(datagram);
        }
        pair.client.deliver(&end);
        assert_client_completes(&mut pair, &format!("{version:?}"));
    }
}

#[test]
fn an_auto_client_puts_a_split_server_hello_together() {
    for version in VERSIONS {
        // Around the two bytes of the cipher suite.
        for split in 0..4 {
            println!("{version:?}: split {split}");
            let mut pair = Pair::with_config(Version::Auto, version, config_builder());
            let mut transmissions = 0;
            pair.connect_over(&mut |side, flight: &mut Vec<Vec<u8>>| {
                let Some(hello) = flight.iter().position(|datagram| {
                    side == Side::Server
                        && is_plaintext_handshake(datagram)
                        && datagram[13] == SERVER_HELLO
                }) else {
                    return;
                };
                let datagram = flight.remove(hello);
                let cipher_suite = 35 + usize::from(datagram[HELLO_SESSION_ID]);
                let mut parts = split_first_message(&datagram, cipher_suite - 1 + split);
                // The parts of the first transmission arrive in the wrong order.
                if transmissions == 0 {
                    parts.reverse();
                }
                transmissions += 1;
                flight.splice(hello..hello, parts);
            });
        }
    }
}

#[test]
fn an_auto_client_recovers_when_a_request_for_a_cookie_does_not_arrive_whole() {
    type Change = fn(Vec<u8>) -> Vec<Vec<u8>>;

    // Where the length of the cookie is, behind the headers and the version.
    const COOKIE_LENGTH: usize = 13 + 12 + 2;
    let changes: [(&str, bool, Change); 5] = [
        ("damaged", false, |mut datagram| {
            datagram[COOKIE_LENGTH] += 1;
            vec![datagram]
        }),
        ("without its end", false, |datagram| {
            split_first_message(&datagram, 20)[..1].to_vec()
        }),
        ("without its start", false, |datagram| {
            split_first_message(&datagram, 20)[1..].to_vec()
        }),
        ("in two parts", true, |datagram| {
            split_first_message(&datagram, 20).to_vec()
        }),
        ("with its end first", true, |datagram| {
            let mut parts = split_first_message(&datagram, 20).to_vec();
            parts.reverse();
            parts
        }),
    ];

    for (name, is_whole, change) in changes {
        println!("{name}");
        let config = config_builder().use_server_cookie(true);
        let mut pair = Pair::with_config(Version::Auto, Version::Dtls12, config);
        let mut is_changed = false;
        let mut network = |side, flight: &mut Vec<Vec<u8>>| {
            if side == Side::Server && !is_changed {
                is_changed = true;
                assert_eq!(flight.len(), 1);
                assert_eq!(flight[0][13], HELLO_VERIFY_REQUEST);
                *flight = change(flight.remove(0));
            }
        };
        pair.run_until(pair.now, &mut network);
        assert_eq!(
            pair.client.connected && pair.server.connected,
            is_whole,
            "{name}: connected without a retransmission"
        );
        pair.connect_over(&mut network);
    }
}

/// Datagrams from which a client cannot tell the version of the server.
fn datagrams_without_a_version() -> Vec<(&'static str, Vec<u8>)> {
    let hello = server_hello([0xC0, 0x2B], &extension_block(&[]));
    let mut in_a_later_epoch = hello.clone();
    in_a_later_epoch[4] = 1;
    let mut later_fragment = hello.clone();
    later_fragment[21] = 1;
    let mut long_session_id = hello.clone();
    long_session_id[HELLO_SESSION_ID] = 0xFF;
    let cut_off = [0, 4, 0, EXT_SUPPORTED_VERSIONS as u8, 0, 2];
    // The first fragment of the hello, with this much of its body.
    let first_fragment = |length: usize| {
        let mut fragment = hello[13..22].to_vec();
        fragment.extend_from_slice(&(length as u32).to_be_bytes()[1..]);
        fragment.extend_from_slice(&hello[25..25 + length]);
        record(HANDSHAKE, 0, 0, &fragment)
    };

    vec![
        ("an empty first fragment", first_fragment(0)),
        ("a fragment without the session id", first_fragment(34)),
        ("a fragment with half a cipher suite", first_fragment(36)),
        ("nothing", Vec::new()),
        ("no record at all", vec![0xFF; 64]),
        ("the start of a record", hello[..40].to_vec()),
        ("a later epoch", in_a_later_epoch),
        ("a later fragment", later_fragment),
        ("a damaged session id length", long_session_id),
        ("a cut off extension", server_hello([0x13, 0x01], &cut_off)),
        (
            "a later message",
            handshake_record(CERTIFICATE, 1, 1, &[0; 40]),
        ),
        ("a protected record", unified_record(2, 0, &[0x5A; 40])),
        (
            "application data",
            record(APPLICATION_DATA, 1, 1, &[0x5A; 40]),
        ),
        ("a ChangeCipherSpec", record(CHANGE_CIPHER_SPEC, 0, 1, &[1])),
        ("a warning", record(ALERT, 0, 0, &[1, 0])),
        ("a protected alert", record(ALERT, 1, 0, &[2, 40])),
    ]
}

#[test]
fn an_auto_client_ignores_what_does_not_tell_the_version() {
    for (name, datagram) in &datagrams_without_a_version() {
        for (server, cookie) in SERVERS {
            let name = format!("{name}, {server:?} server, cookie {cookie}");
            println!("{name}");
            let config = config_builder().use_server_cookie(cookie);
            let mut pair = Pair::with_config(Version::Auto, server, config);
            let mut extra = Some(datagram.clone());
            pair.run_until(pair.now, &mut |side, flight: &mut Vec<Vec<u8>>| {
                if side == Side::Server
                    && let Some(extra) = extra.take()
                {
                    flight.insert(0, extra);
                }
            });
            assert!(
                pair.client.connected && pair.server.connected,
                "{name}: the genuine answer behind it is used at once"
            );
            pair.connect_over(&mut |_, _| {});
        }
    }
}

#[test]
fn ignored_datagrams_do_not_hold_back_the_client_hello() {
    let step = Duration::from_millis(10);
    let send_times = |ignored: &[(&str, Vec<u8>)]| {
        let mut now = Instant::now();
        let mut client = Endpoint::client(Version::Auto, now);
        let mut times = Vec::new();
        for at in 0..1000 {
            for (_, datagram) in ignored {
                client.deliver(datagram);
            }
            let (datagrams, deadline) = client.poll_cycle(OUTPUT_BUFFER);
            times.extend(vec![at; datagrams.len()]);
            if deadline <= now {
                client.tick(now);
            }
            now += step;
        }
        times
    };

    let undisturbed = send_times(&[]);
    assert!(undisturbed.len() >= 3, "{undisturbed:?}");
    assert_eq!(send_times(&datagrams_without_a_version()), undisturbed);
}

#[test]
fn a_fatal_alert_ends_the_attempt_to_connect() {
    for version in [Version::Dtls12, Version::Dtls13, Version::Auto] {
        let now = Instant::now();
        let mut client = Endpoint::client(version, now);
        client.tick(now);
        assert_eq!(client.poll().len(), 1, "{version:?}: the ClientHello");

        let handshake_failure = record(ALERT, 0, 0, &[2, 40]);
        let error = client
            .dtls
            .handle_packet(&handshake_failure)
            .expect_err("the server refuses the ClientHello");
        assert!(error.to_string().contains("fatal alert"), "{error}");
        assert!(!dtls_packet_error_is_droppable_for_test(&error));
        client.poll();
    }
}

#[test]
fn a_fatal_alert_is_found_behind_an_ack() {
    for version in [Version::Dtls13, Version::Auto] {
        let now = Instant::now();
        let mut client = Endpoint::client(version, now);
        client.tick(now);
        client.poll();

        let mut datagram = record(ACK, 0, 0, &[0, 0]);
        datagram.extend_from_slice(&record(ALERT, 0, 1, &[2, 40]));
        let error = client
            .dtls
            .handle_packet(&datagram)
            .expect_err("the server refuses the ClientHello");
        assert!(error.to_string().contains("fatal alert"), "{error}");
    }
}

#[test]
fn an_auto_client_repeats_its_hello_after_one_second() {
    let mut pair = Pair::with_config(Version::Auto, Version::Auto, config_builder());
    let mut hellos = 0;
    // The first timer call comes only when the client asks for it.
    pair.run_until(
        pair.now + Duration::from_millis(1500),
        &mut |_, flight: &mut Vec<Vec<u8>>| {
            hellos += flight.len();
            flight.clear();
        },
    );
    assert_eq!(hellos, 2);
}

#[test]
fn a_lost_flight_is_sent_again_by_its_sender() {
    for version in VERSIONS {
        // The ClientHello, the server's flight and the client's second flight.
        for lost in 0..3 {
            let mut pair = Pair::new(version);
            let mut senders = Vec::new();
            pair.run_until(
                pair.now + Duration::from_secs(2),
                &mut |side, flight: &mut Vec<Vec<u8>>| {
                    // From here on neither side hears from the other.
                    if senders.len() >= lost {
                        flight.clear();
                    }
                    senders.push(side);
                },
            );
            assert!(
                senders[lost + 1..].contains(&senders[lost]),
                "{version:?}, flight {lost}: {senders:?}"
            );
        }
    }
}

#[test]
fn a_server_sends_a_cookie_only_in_answer_to_a_client_hello() {
    for version in VERSIONS {
        let config = config_builder().use_server_cookie(true);
        let mut pair = Pair::with_config(version, version, config);
        let mut senders = Vec::new();
        pair.run_until(
            pair.now + Duration::from_secs(20),
            &mut |side, flight: &mut Vec<Vec<u8>>| {
                // Only the first ClientHello arrives.
                if !senders.is_empty() {
                    flight.clear();
                }
                senders.push(side);
            },
        );
        let sent_by = |side: Side| senders.iter().filter(|sender| **sender == side).count();
        assert_eq!(sent_by(Side::Server), 1, "{version:?}");
        assert!(sent_by(Side::Client) > 2, "{version:?}");
    }
}

#[test]
fn a_pending_handshake_ack_does_not_outlast_the_handshake() {
    let mut pending_acks = 0;
    for received in 1.. {
        let config = config_builder().mtu(220);
        let mut pair = Pair::with_config(Version::Dtls13, Version::Dtls13, config);

        // The rest of the server's flight is late, so the client plans an ACK.
        let mut late = Vec::new();
        pair.run_until(pair.now, &mut |side, flight: &mut Vec<Vec<u8>>| {
            if side == Side::Server {
                late.extend(flight.drain(flight.len().min(received)..));
            }
        });
        if late.is_empty() {
            break;
        }
        let (client_deadline, _) = pair.settle(&mut |_, _| {});
        // Sooner than any retransmission.
        pending_acks += usize::from(client_deadline < pair.now + Duration::from_millis(400));

        // The rest arrives before that ACK is due. The deadline must not stay behind.
        for datagram in &late {
            pair.client.deliver(datagram);
        }
        pair.connect_over(&mut |_, _| {});
    }
    assert!(pending_acks > 0, "some message must have been incomplete");
}

#[test]
fn an_ack_of_an_earlier_transmission_ends_the_flight() {
    let mut pair = Pair::new(Version::Dtls13);
    let mut client_flights = 0;
    let mut acks = Vec::new();
    pair.run_until(
        pair.now + Duration::from_secs(2),
        &mut |side, flight: &mut Vec<Vec<u8>>| match side {
            Side::Client => client_flights += 1,
            // What the server sends after the client's second flight is its ACK.
            Side::Server if client_flights > 1 => acks.append(flight),
            Side::Server => {}
        },
    );
    assert!(client_flights > 2, "the client has repeated its flight");

    // Only the first ACK arrives, after the repetition.
    pair.client.deliver(&acks[0]);
    pair.run_until(
        pair.now + LONG_AFTER,
        &mut |side, flight: &mut Vec<Vec<u8>>| {
            if side == Side::Server {
                flight.clear();
            }
        },
    );
    pair.exchange_without_timers("connected");
}

#[test]
fn a_client_gives_up_when_its_last_flight_is_never_acknowledged() {
    let mut pair = Pair::new(Version::Dtls13);
    let start = pair.now;
    let mut client_flights = 0;
    pair.run_until(start, &mut |side, flight: &mut Vec<Vec<u8>>| match side {
        Side::Client => client_flights += 1,
        Side::Server if client_flights > 1 => flight.clear(),
        Side::Server => {}
    });
    assert!(pair.client.connected);

    for _ in 0..20 {
        let (_, deadline) = pair.client.poll_cycle(OUTPUT_BUFFER);
        assert!(deadline < start + Duration::from_secs(40), "a timer runs");
        if let Err(error) = pair.client.dtls.handle_timeout(deadline) {
            assert!(matches!(error, dimpl::Error::Timeout(_)), "{error}");
            return;
        }
    }
    panic!("the client must give up after its retries");
}

/// After how many records an endpoint of `pair_with_key_updates` updates its keys, at
/// the latest.
const KEY_UPDATE_LIMIT: usize = 8;

/// A connected DTLS 1.3 pair in which the chosen sides update their keys regularly.
/// The other side answers each update with one of its own.
fn pair_with_key_updates(client_updates: bool, server_updates: bool) -> Pair {
    let mut pair = new_pair_with_key_updates(client_updates, server_updates);
    pair.run_until(pair.now + RECOVERY, &mut |_, _| {});
    assert!(pair.client.connected && pair.server.connected);
    pair
}

fn new_pair_with_key_updates(client_updates: bool, server_updates: bool) -> Pair {
    let now = Instant::now();
    let endpoint = |is_client, updates| {
        let mut config = config_builder();
        if updates {
            config = config.aead_encryption_limit(KEY_UPDATE_LIMIT as u64);
        }
        let config = Arc::new(config.build().expect("build config"));
        let chain = certificate_chain(1);
        Endpoint::new(Version::Dtls13, is_client, config, chain, now)
    };
    Pair {
        client: endpoint(true, client_updates),
        server: endpoint(false, server_updates),
        now,
        sent_by_client: Vec::new(),
    }
}

/// The low bits of the epoch a DTLS 1.3 record is protected in. They are 3 until the
/// first key update.
fn epoch_bits(datagram: &[u8]) -> usize {
    usize::from(datagram[0] & 3)
}

#[test]
fn a_key_update_recovers_from_the_loss_of_any_one_flight() {
    for (client_updates, server_updates) in [(true, false), (false, true), (true, true)] {
        for lost in 0.. {
            println!("client {client_updates}, server {server_updates}: flight {lost} is lost");
            let mut pair = pair_with_key_updates(client_updates, server_updates);

            // Both sides reach the limit before either hears from the other.
            let from_client: Vec<_> = (0..KEY_UPDATE_LIMIT)
                .map(|_| seal(&mut pair.client, b"data"))
                .collect();
            let from_server: Vec<_> = (0..KEY_UPDATE_LIMIT)
                .map(|_| seal(&mut pair.server, b"data"))
                .collect();
            for datagram in &from_client {
                pair.server.deliver(datagram);
            }
            for datagram in &from_server {
                pair.client.deliver(datagram);
            }

            let flights = Cell::new(0);
            let mut network = lose_flight(lost, &flights);
            pair.run_until(pair.now + RECOVERY, &mut network);
            let from_client = seal(&mut pair.client, b"with new keys");
            let from_server = seal(&mut pair.server, b"with new keys");
            assert!(!client_updates || epoch_bits(&from_client) != 3);
            assert!(!server_updates || epoch_bits(&from_server) != 3);
            pair.server.deliver(&from_client);
            pair.client.deliver(&from_server);
            // Collects what has arrived, and carries the answer to the key update.
            pair.settle(&mut network);
            for (side, endpoint) in [(Side::Client, &pair.client), (Side::Server, &pair.server)] {
                let arrived = endpoint.app_data.last().map(Vec::as_slice);
                assert_eq!(arrived, Some(&b"with new keys"[..]), "at the {side:?}");
            }

            pair.run_until(pair.now + LONG_AFTER, &mut network);
            pair.exchange_without_timers("much later");
            if flights.get() <= lost {
                assert!(lost >= 2, "a key update and its ACK");
                break;
            }
        }
    }
}

#[test]
fn a_key_update_is_answered_without_another_event() {
    for client_updates in [true, false] {
        let mut pair = pair_with_key_updates(client_updates, !client_updates);
        let now = pair.now;
        let (updating, answering) = if client_updates {
            (&mut pair.client, &mut pair.server)
        } else {
            (&mut pair.server, &mut pair.client)
        };
        for _ in 0..KEY_UPDATE_LIMIT {
            answering.deliver(&seal(updating, b"data"));
        }
        updating.tick(now);

        // No time passes, and there is no application data to carry the answer.
        pair.run_until(now, &mut |_, _| {});
        for endpoint in [&mut pair.client, &mut pair.server] {
            assert_ne!(epoch_bits(&seal(endpoint, b"with new keys")), 3);
        }
        pair.run_until(now + LONG_AFTER, &mut |_, _| {});
        pair.exchange_without_timers("much later");
    }
}

#[test]
fn new_keys_are_used_only_after_the_key_update_is_acknowledged() {
    fn assert_readable_now(sender: &mut Endpoint, receiver: &mut Endpoint) {
        let datagram = seal(sender, b"overtaking");
        assert_eq!(epoch_bits(&datagram), 3, "protected with the old keys");
        receiver.deliver(&datagram);
        receiver.poll();
        let arrived = receiver.app_data.last().map(Vec::as_slice);
        assert_eq!(arrived, Some(&b"overtaking"[..]));
    }

    for client_updates in [true, false] {
        let mut pair = pair_with_key_updates(client_updates, !client_updates);
        let now = pair.now;
        let (updating, answering) = if client_updates {
            (&mut pair.client, &mut pair.server)
        } else {
            (&mut pair.server, &mut pair.client)
        };
        for _ in 0..KEY_UPDATE_LIMIT {
            answering.deliver(&seal(updating, b"data"));
        }
        updating.tick(now);
        let key_update = updating.poll().concat();
        assert!(!key_update.is_empty());

        // Application data overtakes the KeyUpdate, and then the answer to it.
        assert_readable_now(updating, answering);
        answering.deliver(&key_update);
        let ack = answering.poll().concat();
        answering.tick(now);
        let answer = answering.poll().concat();
        assert!(!ack.is_empty() && !answer.is_empty());
        assert_readable_now(answering, updating);

        updating.deliver(&ack);
        updating.deliver(&answer);
        pair.run_until(now, &mut |_, _| {});
        for endpoint in [&mut pair.client, &mut pair.server] {
            assert_ne!(epoch_bits(&seal(endpoint, b"with new keys")), 3);
        }
        pair.run_until(now + LONG_AFTER, &mut |_, _| {});
        pair.exchange_without_timers("much later");
    }
}

#[test]
fn a_key_update_waits_until_the_last_flight_is_acknowledged() {
    let pair = new_pair_with_key_updates(true, false);
    let mut pair = pair_without_the_last_client_flight(pair);
    for _ in 0..KEY_UPDATE_LIMIT {
        pair.server.deliver(&seal(&mut pair.client, b"data"));
    }
    pair.client.tick(pair.now);
    assert!(pair.client.poll().is_empty(), "no KeyUpdate yet");

    pair.connect_over(&mut |_, _| {});
    assert_ne!(epoch_bits(&seal(&mut pair.client, b"with new keys")), 3);
}

#[test]
fn keys_can_be_updated_through_every_value_of_the_epoch_bits() {
    const MESSAGES: usize = 100;

    let mut pair = pair_with_key_updates(true, false);
    let mut epoch_bits_seen = [[false; 4]; 2];
    for _ in 0..MESSAGES {
        let from_client = seal(&mut pair.client, b"from the client");
        let from_server = seal(&mut pair.server, b"from the server");
        epoch_bits_seen[0][epoch_bits(&from_client)] = true;
        epoch_bits_seen[1][epoch_bits(&from_server)] = true;
        pair.server.deliver(&from_client);
        pair.client.deliver(&from_server);
        pair.settle(&mut |_, _| {});
    }
    assert_eq!(epoch_bits_seen, [[true; 4]; 2]);
    assert_eq!(pair.server.app_data, vec![b"from the client"; MESSAGES]);
    assert_eq!(pair.client.app_data, vec![b"from the server"; MESSAGES]);

    pair.run_until(pair.now + LONG_AFTER, &mut |_, _| {});
    pair.exchange_without_timers("much later");
}

/// The first cipher suite of the default provider, for a side that sends handshake
/// messages after the handshake. The engine itself never sends a session ticket.
#[derive(Debug)]
struct PostHandshakeSuite;

static POST_HANDSHAKE_SUITES: &[&dyn SupportedDtls13CipherSuite] = &[&PostHandshakeSuite];

impl PostHandshakeSuite {
    fn suite_in_use() -> &'static dyn SupportedDtls13CipherSuite {
        aws_lc_rs::default_provider().dtls13_cipher_suites[0]
    }
}

impl SupportedDtls13CipherSuite for PostHandshakeSuite {
    fn suite(&self) -> Dtls13CipherSuite {
        Self::suite_in_use().suite()
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        Self::suite_in_use().hash_algorithm()
    }

    fn key_len(&self) -> usize {
        Self::suite_in_use().key_len()
    }

    fn iv_len(&self) -> usize {
        Self::suite_in_use().iv_len()
    }

    fn tag_len(&self) -> usize {
        Self::suite_in_use().tag_len()
    }

    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, String> {
        let cipher = Self::suite_in_use().create_cipher(key)?;
        Ok(Box::new(PostHandshakeCipher(cipher)))
    }

    fn encrypt_sn(&self, sn_key: &[u8], sample: &[u8; 16]) -> [u8; 16] {
        Self::suite_in_use().encrypt_sn(sn_key, sample)
    }
}

/// The epoch and sequence number of each record that an ACK names.
type AckedRecords = Vec<(u64, u64)>;

thread_local! {
    /// The ACKs that endpoints with this suite have sent. A test has its own thread.
    static SENT_ACKS: RefCell<Vec<AckedRecords>> = const { RefCell::new(Vec::new()) };
}

/// Sends application data that starts like a handshake message as one, and notes what
/// each ACK names. The type of a protected record is its last byte before encryption.
#[derive(Debug)]
struct PostHandshakeCipher(Box<dyn Cipher>);

impl Cipher for PostHandshakeCipher {
    fn encrypt(&mut self, plaintext: &mut Buf, aad: Aad, nonce: Nonce) -> Result<(), String> {
        match &mut plaintext[..] {
            [
                NEW_SESSION_TICKET | CERTIFICATE_REQUEST | KEY_UPDATE,
                ..,
                content_type,
            ] if *content_type == APPLICATION_DATA => *content_type = HANDSHAKE,
            [_, _, numbers @ .., ACK] => {
                let number = |bytes: &[u8]| {
                    let bytes = bytes.try_into().expect("8 bytes");
                    u64::from_be_bytes(bytes)
                };
                let (numbers, _) = numbers.as_chunks::<16>();
                let ack = numbers
                    .iter()
                    .map(|pair| (number(&pair[..8]), number(&pair[8..])));
                SENT_ACKS.with_borrow_mut(|acks| acks.push(ack.collect()));
            }
            _ => {}
        }
        self.0.encrypt(plaintext, aad, nonce)
    }

    fn decrypt(&mut self, ciphertext: &mut TmpBuf, aad: Aad, nonce: Nonce) -> Result<(), String> {
        self.0.decrypt(ciphertext, aad, nonce)
    }
}

/// The number of the server's first message after the handshake. ServerHello,
/// EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify and Finished
/// come before it.
const FIRST_AFTER_THE_HANDSHAKE: u16 = 6;

/// A connected DTLS 1.3 pair. `seal` makes a handshake record of what
/// `message_after_the_handshake` returns.
fn pair_with_messages_after_the_handshake() -> Pair {
    pair_with_messages_and_chain(config_builder(), 1)
}

/// Like `pair_with_messages_after_the_handshake`, with other settings and this many
/// certificates in the server's chain.
fn pair_with_messages_and_chain(config: ConfigBuilder, chain_length: usize) -> Pair {
    let provider = CryptoProvider {
        dtls13_cipher_suites: POST_HANDSHAKE_SUITES,
        ..aws_lc_rs::default_provider()
    };
    let config = config.with_crypto_provider(provider);
    let config = Arc::new(config.build().expect("build config"));
    let now = Instant::now();
    let endpoint =
        |is_client, chain| Endpoint::new(Version::Dtls13, is_client, config.clone(), chain, now);
    let mut pair = Pair {
        client: endpoint(true, certificate_chain(1)),
        server: endpoint(false, certificate_chain(chain_length)),
        now,
        sent_by_client: Vec::new(),
    };
    pair.run_until(pair.now + RECOVERY, &mut |_, _| {});
    assert!(pair.client.connected && pair.server.connected);
    pair
}

/// The `n`th message after the handshake. All but a KeyUpdate have the body of a
/// session ticket.
fn message_after_the_handshake(msg_type: u8, n: u16) -> Vec<u8> {
    let body: &[u8] = if msg_type == KEY_UPDATE {
        &[0] // no answer requested
    } else {
        // Lifetime, age_add, no nonce, a ticket of one byte and no extensions.
        &[0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 1, 42, 0, 0]
    };
    let message_seq = FIRST_AFTER_THE_HANDSHAKE + n;
    handshake_record(msg_type, 0, message_seq, body)[13..].to_vec()
}

/// Deliver a datagram to the client and return what it acknowledges.
fn acknowledged_by_client(pair: &mut Pair, datagram: &[u8]) -> Vec<AckedRecords> {
    SENT_ACKS.take();
    pair.client.deliver(datagram);
    pair.client.poll();
    SENT_ACKS.take()
}

#[test]
fn an_ack_names_only_messages_that_have_been_processed() {
    let mut pair = pair_with_messages_after_the_handshake();
    let [first, second, key_update] = [
        message_after_the_handshake(NEW_SESSION_TICKET, 0),
        message_after_the_handshake(NEW_SESSION_TICKET, 1),
        message_after_the_handshake(KEY_UPDATE, 2),
    ]
    .map(|message| seal(&mut pair.server, &message));

    // The KeyUpdate waits for both tickets. The peer must not use its new keys yet.
    assert!(acknowledged_by_client(&mut pair, &key_update).is_empty());
    let acks = acknowledged_by_client(&mut pair, &first);
    assert_eq!(acks.len(), 1);
    let &[(3, first_record)] = &acks[0][..] else {
        panic!("only the first ticket: {acks:?}");
    };
    let acks = acknowledged_by_client(&mut pair, &second);
    assert_eq!(
        acks.concat(),
        [(3, first_record + 1), (3, first_record + 2)]
    );
}

#[test]
fn an_ack_names_records_in_increasing_order() {
    let mut pair = pair_with_messages_after_the_handshake();
    let tickets = [0, 1, 2].map(|n| {
        let ticket = message_after_the_handshake(NEW_SESSION_TICKET, n);
        seal(&mut pair.server, &ticket)
    });
    for early in [2, 1] {
        assert!(acknowledged_by_client(&mut pair, &tickets[early]).is_empty());
    }

    let acks = acknowledged_by_client(&mut pair, &tickets[0]);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].len(), 3);
    assert!(acks[0].is_sorted(), "{acks:?}");
}

#[test]
fn a_ticket_is_acknowledged_after_a_long_server_flight() {
    // The server's flight has more records than one ACK names.
    let config = config_builder()
        .mtu(100)
        .max_queue_tx(200)
        .max_queue_rx(200);
    let mut pair = pair_with_messages_and_chain(config, 9);
    let ticket = message_after_the_handshake(NEW_SESSION_TICKET, 0);
    let datagram = seal(&mut pair.server, &ticket);

    let acks = acknowledged_by_client(&mut pair, &datagram);
    assert_eq!(acks.len(), 1);
    assert!(matches!(acks[0][..], [(3, _)]), "{acks:?}");
}

#[test]
fn every_message_of_an_acknowledged_record_is_used() {
    let mut pair = pair_with_messages_after_the_handshake();
    let mut next = 0;
    // How many tickets share a record, and whether the client uses them.
    for (tickets, is_used) in [(9, true), (40, true), (65, false), (1, true)] {
        let record: Vec<u8> = (next..next + tickets)
            .flat_map(|n| message_after_the_handshake(NEW_SESSION_TICKET, n))
            .collect();
        let datagram = seal(&mut pair.server, &record);
        let acks = acknowledged_by_client(&mut pair, &datagram);
        assert_eq!(acks.len(), usize::from(is_used), "{tickets} tickets");
        if is_used {
            next += tickets;
        }
    }
    pair.exchange_without_timers("after the tickets");
}

#[test]
fn early_tickets_do_not_block_the_receive_queue() {
    // More than the receive queue holds.
    const MESSAGES: u16 = 40;

    let ticket = |n| message_after_the_handshake(NEW_SESSION_TICKET, n);
    for early in [vec![ticket(1)], vec![b"data".to_vec(), ticket(1)]] {
        let mut pair = pair_with_messages_after_the_handshake();
        for message in &early {
            pair.server
                .dtls
                .send_application_data(message)
                .expect("send a ticket");
        }
        for datagram in pair.server.poll() {
            assert!(acknowledged_by_client(&mut pair, &datagram).is_empty());
        }
        for n in 0..MESSAGES {
            let message = format!("message {n}");
            pair.client
                .deliver(&seal(&mut pair.server, message.as_bytes()));
            pair.client.poll();
            let arrived = pair.client.app_data.last().map(Vec::as_slice);
            assert_eq!(arrived, Some(message.as_bytes()));
        }

        let missing = seal(&mut pair.server, &ticket(0));
        let acks = acknowledged_by_client(&mut pair, &missing);
        assert_eq!(acks.concat().len(), 2, "both tickets");
        pair.exchange_without_timers("after the tickets");
    }

    // The tickets alone fill the queue.
    let mut pair = pair_with_messages_after_the_handshake();
    for n in 1..=MESSAGES {
        let datagram = seal(&mut pair.server, &ticket(n));
        assert!(acknowledged_by_client(&mut pair, &datagram).is_empty());
    }
    for n in 0..=MESSAGES {
        // The server repeats those it has no ACK for.
        let datagram = seal(&mut pair.server, &ticket(n));
        let acks = acknowledged_by_client(&mut pair, &datagram);
        assert_eq!(acks.len(), 1, "ticket {n}");
    }
    pair.exchange_without_timers("after the tickets");
}

#[test]
fn a_client_acknowledges_session_tickets_and_goes_on() {
    let mut pair = pair_with_messages_after_the_handshake();
    let ticket = |n| message_after_the_handshake(NEW_SESSION_TICKET, n);

    // What the server sends in one datagram, one record each, and whether the client
    // has something to acknowledge.
    for (name, records, acknowledged) in [
        ("a ticket", vec![ticket(0)], true),
        ("the same ticket again", vec![ticket(0)], true),
        ("a repeated and a new one", vec![ticket(0), ticket(1)], true),
        (
            "a repeated and a new one in one record",
            vec![[ticket(1), ticket(2)].concat()],
            true,
        ),
        ("one that is early", vec![ticket(4)], false),
        ("the one before it", vec![ticket(3)], true),
        ("all of them again", (0..5).map(ticket).collect(), true),
        ("the next one", vec![ticket(5)], true),
    ] {
        for record in &records {
            pair.server
                .dtls
                .send_application_data(record)
                .expect("send a ticket");
        }
        let datagrams = pair.server.poll();
        assert_eq!(datagrams.len(), 1, "{name}");
        pair.client
            .dtls
            .handle_packet(&datagrams[0])
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        let answer = pair.client.poll();
        assert_eq!(answer.len(), usize::from(acknowledged), "{name}");
        for datagram in &answer {
            pair.server.deliver(datagram);
        }
    }
    assert!(pair.client.app_data.is_empty(), "tickets are not delivered");
    assert!(pair.server.app_data.is_empty());

    pair.exchange_without_timers("after the tickets");
    pair.run_until(pair.now + LONG_AFTER, &mut |_, _| {});
    pair.exchange_without_timers("much later");
}

#[test]
fn session_tickets_behind_application_data_do_not_fill_the_receive_queue() {
    const MESSAGES: u16 = 100;

    let mut pair = pair_with_messages_after_the_handshake();
    for n in 0..MESSAGES {
        for message in [
            b"data".to_vec(),
            message_after_the_handshake(NEW_SESSION_TICKET, n),
        ] {
            pair.server
                .dtls
                .send_application_data(&message)
                .expect("send application data");
        }
        let datagrams = pair.server.poll();
        assert_eq!(datagrams.len(), 1, "both share a datagram");
        pair.client.deliver(&datagrams[0]);
        assert_eq!(pair.client.poll().len(), 1, "ticket {n} is acknowledged");
    }
    assert_eq!(pair.client.app_data, vec![b"data"; usize::from(MESSAGES)]);
    pair.exchange_without_timers("after the tickets");
}

#[test]
fn tickets_that_share_datagrams_with_application_data_can_be_out_of_order() {
    let mut pair = pair_with_messages_after_the_handshake();
    let ticket = |n| message_after_the_handshake(NEW_SESSION_TICKET, n);
    let data = || b"data".to_vec();

    // What the server sends in one datagram, one record each, and whether the client
    // has something to acknowledge.
    for (name, messages, acknowledged) in [
        ("one that is early", vec![data(), ticket(1)], false),
        ("the one before it", vec![data(), ticket(0)], true),
        ("another early one", vec![ticket(3)], false),
        (
            "the ones around it",
            vec![ticket(2), data(), ticket(4)],
            true,
        ),
        ("the next one", vec![data(), ticket(5)], true),
    ] {
        for message in &messages {
            pair.server
                .dtls
                .send_application_data(message)
                .expect("send application data");
        }
        let datagrams = pair.server.poll();
        assert_eq!(datagrams.len(), 1, "{name}");
        pair.client
            .dtls
            .handle_packet(&datagrams[0])
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        let answer = pair.client.poll();
        assert_eq!(answer.len(), usize::from(acknowledged), "{name}");
    }
    assert_eq!(pair.client.app_data, [b"data"; 4]);
    pair.exchange_without_timers("after the tickets");
}

#[test]
fn a_refused_message_does_not_take_application_data_with_it() {
    let mut pair = pair_with_messages_after_the_handshake();
    for message in [
        b"data".to_vec(),
        message_after_the_handshake(CERTIFICATE_REQUEST, 0),
    ] {
        pair.server
            .dtls
            .send_application_data(&message)
            .expect("send application data");
    }
    let datagrams = pair.server.poll();
    assert_eq!(datagrams.len(), 1, "both share a datagram");

    let error = pair
        .client
        .dtls
        .handle_packet(&datagrams[0])
        .expect_err("refuse the message");
    assert!(
        matches!(error, dimpl::Error::RenegotiationAttempt),
        "{error}"
    );
    assert!(pair.client.poll().is_empty(), "nothing to acknowledge");
    assert_eq!(pair.client.app_data, [b"data"]);
    pair.exchange_without_timers("the session goes on");
}

#[test]
fn other_messages_after_the_handshake_are_refused_without_an_answer() {
    let mut pair = pair_with_messages_after_the_handshake();
    let request = message_after_the_handshake(CERTIFICATE_REQUEST, 0);
    let ticket = message_after_the_handshake(NEW_SESSION_TICKET, 0);
    let to_client = seal(&mut pair.server, &request);
    // Only a server issues tickets.
    let to_server = seal(&mut pair.client, &ticket);

    for (endpoint, datagram) in [(&mut pair.client, to_client), (&mut pair.server, to_server)] {
        let error = endpoint
            .dtls
            .handle_packet(&datagram)
            .expect_err("refuse the message");
        assert!(
            matches!(error, dimpl::Error::RenegotiationAttempt),
            "{error}"
        );
        assert!(dtls_packet_error_is_droppable_for_test(&error));
        assert!(endpoint.poll().is_empty(), "nothing to acknowledge");
    }
    pair.exchange_without_timers("the session goes on");
}
