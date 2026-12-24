use std::ops::Deref;
use std::sync::atomic::{AtomicBool, Ordering};

use arrayvec::ArrayVec;
use std::fmt;

use crate::Error;
use crate::buffer::{Buf, TmpBuf};
use crate::crypto::{Aad, Nonce};
use crate::dtls12::message::{ContentType, DTLSRecord, Dtls12CipherSuite, Handshake, Sequence};

/// Records in one datagram that may fail decryption before the rest of the
/// datagram is discarded unread. Bounds the work a forged datagram can cause.
const MAX_DECRYPT_FAILURES: usize = 4;

/// Holds both the UDP packet and the parsed result of that packet.
pub struct Incoming {
    // Box is here to reduce the size of the Incoming struct
    // to be passed in register instead of using memmove.
    records: Box<Records>,
}

impl Incoming {
    pub fn records(&self) -> &Records {
        &self.records
    }

    pub fn first(&self) -> &Record {
        // Invariant: Every Incoming must have at least one Record
        // or the parser of Incoming returns None.
        &self.records()[0]
    }

    pub fn into_records(self) -> impl Iterator<Item = Record> {
        self.records.records.into_iter()
    }

    /// What is left of this datagram without the records and messages that have been
    /// handled.
    pub fn into_pending(self) -> Option<Incoming> {
        let mut records = self.records;
        records.records.retain(|record| !record.is_handled());
        for record in &mut records.records {
            record.retain_handshakes(|handshake| !handshake.is_handled());
        }
        (!records.records.is_empty()).then_some(Incoming { records })
    }
}

impl Incoming {
    /// Parse an incoming UDP packet
    ///
    /// * `packet` is the data from the UDP socket.
    /// * `decrypt` provides the decryption operations for encrypted records.
    /// * `cs` is the negotiated cipher suite, if any.
    ///
    /// Will surface parser errors.
    pub fn parse_packet(
        packet: &[u8],
        decrypt: &mut dyn RecordHandler,
        cs: Option<Dtls12CipherSuite>,
    ) -> Result<Option<Self>, Error> {
        Self::parse_with_failures(packet, decrypt, cs, &mut 0)
    }

    /// Buffered records from one datagram share the count across parse calls.
    pub fn parse_with_failures(
        packet: &[u8],
        decrypt: &mut dyn RecordHandler,
        cs: Option<Dtls12CipherSuite>,
        decrypt_failures: &mut usize,
    ) -> Result<Option<Self>, Error> {
        // Parse records directly from packet, copying each record ONCE into its own buffer
        let records = Records::parse(packet, decrypt, cs, decrypt_failures)?;

        // We need at least one Record to be valid. For replayed frames, we discard
        // the records, hence this might be None
        if records.records.is_empty() {
            return Ok(None);
        }

        let records = Box::new(records);

        Ok(Some(Incoming { records }))
    }
}

/// A number of records parsed from a single UDP packet.
#[derive(Debug)]
pub struct Records {
    pub records: ArrayVec<Record, 8>,
}

impl Records {
    pub fn parse(
        mut packet: &[u8],
        decrypt: &mut dyn RecordHandler,
        cs: Option<Dtls12CipherSuite>,
        decrypt_failures: &mut usize,
    ) -> Result<Records, Error> {
        let mut parsed_records: ArrayVec<Record, 8> = ArrayVec::new();

        // Find record boundaries and copy each record ONCE from the packet
        while !packet.is_empty() {
            if *decrypt_failures >= MAX_DECRYPT_FAILURES {
                trace!("Discarding rest of datagram: {decrypt_failures} records failed decryption");
                break;
            }

            if packet.len() < DTLSRecord::HEADER_LEN {
                return Err(Error::ParseIncomplete);
            }

            let length_bytes: [u8; 2] = packet[DTLSRecord::LENGTH_OFFSET].try_into().unwrap();
            let length = u16::from_be_bytes(length_bytes) as usize;
            let record_end = DTLSRecord::HEADER_LEN + length;

            if packet.len() < record_end {
                return Err(Error::ParseIncomplete);
            }

            // This is the ONLY copy: packet -> record buffer
            let record_slice = &packet[..record_end];
            match Record::parse(record_slice, decrypt, cs, decrypt_failures) {
                Ok(record) => {
                    if let Some(record) = record {
                        if parsed_records.try_push(record).is_err() {
                            return Err(Error::TooManyRecords);
                        }
                    } else {
                        trace!("Discarding replayed rec");
                    }
                }
                Err(e) => return Err(e),
            }

            packet = &packet[record_end..];
        }

        let mut records = ArrayVec::new();
        for record in parsed_records {
            if let Some(record) = decrypt.classify_record(record)? {
                records
                    .try_push(record)
                    .expect("filtered records cannot exceed parsed records");
            }
        }

        Ok(Records { records })
    }
}

impl Deref for Records {
    type Target = [Record];

    fn deref(&self) -> &Self::Target {
        &self.records
    }
}

pub struct Record {
    buffer: Buf,
    // Box is here to reduce the size of the Record struct
    // to be passed in register instead of using memmove.
    parsed: Box<ParsedRecord>,
    /// Whether the content was decrypted, i.e. authenticated, by this engine.
    decrypted: bool,
}

impl Record {
    /// The first parse pass only parses the DTLSRecord header which is unencrypted.
    /// Copies record data from UDP packet ONCE into a pooled buffer.
    pub fn parse(
        record_slice: &[u8],
        decrypt: &mut dyn RecordHandler,
        cs: Option<Dtls12CipherSuite>,
        decrypt_failures: &mut usize,
    ) -> Result<Option<Record>, Error> {
        // ONLY COPY: UDP packet slice -> pooled buffer
        let mut buffer = decrypt.pop_buffer();
        buffer.extend_from_slice(record_slice);
        let parsed = match ParsedRecord::parse(&buffer, cs, 0) {
            Ok(p) => p,
            Err(e) => {
                // RFC 6347 §4.1.2.7: Invalid records SHOULD be silently discarded.
                // This includes epoch 0 records with invalid ContentType.
                trace!("Discarding record: parse failed: {}", e);
                return Ok(None);
            }
        };
        let mut parsed = Box::new(parsed);
        let sequence = parsed.record.sequence;

        if sequence.epoch == 0 {
            return Ok(Some(Record {
                buffer,
                parsed,
                decrypted: false,
            }));
        }

        // Renegotiation is not supported, so epoch 1 is the only protected epoch.
        if sequence.epoch > 1 {
            trace!("Discarding record: unsupported epoch {}", sequence.epoch);
            return Ok(None);
        }

        // It is not enough to only look at the epoch, since to be able to decrypt the entire
        // preceeding set of flights sets up the cryptographic context. In a situation with
        // packet loss, we can end up seeing epoch 1 records before we can decrypt them.
        if !decrypt.is_peer_encryption_enabled() {
            // The fragment is still ciphertext. Keep it opaque until it can be
            // decrypted, whatever its bytes happen to look like.
            parsed.handshakes.clear();
            return Ok(Some(Record {
                buffer,
                parsed,
                decrypted: false,
            }));
        }

        // We need to decrypt the record and redo the parsing.
        let dtls = &parsed.record;
        let content_type = dtls.content_type;

        // Anti-replay check (read-only, does not update window)
        if !decrypt.replay_check(sequence) {
            return Ok(None);
        }

        // A protected fragment always holds the explicit nonce and the AEAD tag.
        if (dtls.length as usize) < decrypt.min_protected_fragment_len() {
            trace!("Discarding record: shorter than its record protection");
            return Ok(None);
        }

        // Get a reference to the buffer
        let (aad, nonce) = decrypt.decryption_aad_and_nonce(dtls, &buffer);

        let explicit_nonce_len = decrypt.explicit_nonce_len();

        // Local shorthand for where the encrypted ciphertext starts
        let ciph = DTLSRecord::HEADER_LEN + explicit_nonce_len;

        // The encrypted part is after the DTLS header and optional explicit nonce.
        // The entire buffer is only the single record, since we chunk
        // records up in Records::parse()
        let ciphertext = &mut buffer[ciph..];

        let new_len = {
            let mut buffer = TmpBuf::new(ciphertext);

            // This decrypts in place.
            if let Err(e) = decrypt.decrypt_data(&mut buffer, aad, nonce) {
                *decrypt_failures += 1;

                if !decrypt.can_discard_bad_protected_record() {
                    return Err(e);
                }

                trace!("Discarding record: decrypt failed: {}", e);
                return Ok(None);
            }

            buffer.len()
        };

        // Decryption succeeded — now commit the replay window update.
        // RFC 6347 §4.1.2.6: "The receive window is updated only if the
        // MAC verification succeeds."
        decrypt.replay_update(sequence);

        // The record is now authenticated. Tell the handler so it can act on a
        // confirmed-genuine record (e.g. mark the peer past its handshake).
        decrypt.note_decrypted_record(content_type);

        // Update the length of the record.
        buffer[11] = (new_len >> 8) as u8;
        buffer[12] = new_len as u8;

        let parsed = match ParsedRecord::parse(&buffer, cs, explicit_nonce_len) {
            Ok(p) => Box::new(p),
            Err(e) => {
                trace!("Discarding record: parse after decrypt failed: {}", e);
                return Ok(None);
            }
        };

        Ok(Some(Record {
            buffer,
            parsed,
            decrypted: true,
        }))
    }

    pub fn record(&self) -> &DTLSRecord {
        &self.parsed.record
    }

    pub fn handshakes(&self) -> &[Handshake] {
        &self.parsed.handshakes
    }

    pub fn retain_handshakes(&mut self, mut keep: impl FnMut(&Handshake) -> bool) {
        self.parsed.handshakes.retain(|handshake| keep(handshake));
    }

    pub fn first_handshake(&self) -> Option<&Handshake> {
        self.parsed.handshakes.first()
    }

    /// Whether the content was decrypted, i.e. authenticated, by this engine.
    pub fn is_decrypted(&self) -> bool {
        self.decrypted
    }

    pub fn is_handled(&self) -> bool {
        if self.parsed.handshakes.is_empty() {
            self.parsed.handled.load(Ordering::Relaxed)
        } else {
            self.parsed.handshakes.iter().all(|h| h.is_handled())
        }
    }

    pub fn set_handled(&self) {
        // Handshakes should be empty because we set_handled() on them individually
        // during defragmentation. set_handled() on the record is only for non-handshakes.
        assert!(self.parsed.handshakes.is_empty());
        self.parsed.handled.store(true, Ordering::Relaxed);
    }

    pub fn buffer(&self) -> &[u8] {
        &self.buffer
    }

    pub(crate) fn into_buffer(self) -> Buf {
        self.buffer
    }
}

pub struct ParsedRecord {
    record: DTLSRecord,
    handshakes: ArrayVec<Handshake, 8>,
    handled: AtomicBool,
}

impl ParsedRecord {
    pub fn parse(
        input: &[u8],
        cipher_suite: Option<Dtls12CipherSuite>,
        offset: usize,
    ) -> Result<ParsedRecord, Error> {
        let (_, record) = DTLSRecord::parse(input, 0, offset)?;

        let handshakes = if record.content_type == ContentType::Handshake {
            // This will also return None on the encrypted Finished after ChangeCipherSpec.
            // However we will then decrypt and try again.
            let fragment_offset = record.fragment_range.start;
            parse_handshakes(record.fragment(input), fragment_offset, cipher_suite)
        } else {
            ArrayVec::new()
        };

        Ok(ParsedRecord {
            record,
            handshakes,
            handled: AtomicBool::new(false),
        })
    }
}

/// Trait abstracting record parsing-time handling for incoming records.
///
/// This decouples the record parser from the full `Engine`, allowing the parse loop
/// to decrypt records, classify control records, and queue only the records that
/// should survive into `Incoming`.
pub trait RecordHandler {
    /// Take a buffer from the pool that consumed records return their buffer to.
    fn pop_buffer(&mut self) -> Buf;
    fn classify_record(&mut self, record: Record) -> Result<Option<Record>, Error>;
    fn is_peer_encryption_enabled(&self) -> bool;
    fn replay_check(&self, seq: Sequence) -> bool;
    fn replay_update(&mut self, seq: Sequence);
    fn decryption_aad_and_nonce(&self, dtls: &DTLSRecord, buf: &[u8]) -> (Aad, Nonce);
    fn explicit_nonce_len(&self) -> usize;
    /// Shortest fragment the negotiated suite can protect (explicit nonce and tag).
    fn min_protected_fragment_len(&self) -> usize;
    fn decrypt_data(
        &mut self,
        ciphertext: &mut TmpBuf,
        aad: Aad,
        nonce: Nonce,
    ) -> Result<(), Error>;

    /// Whether a record that fails to decrypt is discarded instead of reported.
    fn can_discard_bad_protected_record(&self) -> bool {
        false
    }

    /// Called once a record has been successfully decrypted, i.e. authenticated.
    fn note_decrypted_record(&mut self, _content_type: ContentType) {}
}

fn parse_handshakes(
    mut input: &[u8],
    mut base_offset: usize,
    cipher_suite: Option<Dtls12CipherSuite>,
) -> ArrayVec<Handshake, 8> {
    let mut handshakes = ArrayVec::new();
    while !input.is_empty() {
        if let Ok((remaining, handshake)) = Handshake::parse(input, base_offset, cipher_suite, true)
        {
            let len = input.len() - remaining.len();
            base_offset += len;
            input = remaining;
            if handshakes.try_push(handshake).is_err() {
                break;
            }
        } else {
            break;
        }
    }
    handshakes
}

impl fmt::Debug for Incoming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Incoming")
            .field("records", &self.records())
            .finish()
    }
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record")
            .field("record", &self.parsed.record)
            .field("handshakes", &self.parsed.handshakes)
            .finish()
    }
}

/*
Why it is sound to assert UnwindSafe for Incoming

- No internal unwind boundaries: this crate does not use catch_unwind. We do not
  cross panic boundaries internally while mutating state. This marker exists to
  document that external callers can wrap our APIs in catch_unwind without
  observing broken invariants from this type.

- Read-only builders: our dependent builders (e.g., ParsedRecord::parse) take
  only a &[u8] to the buffer and do not mutate the buffer during construction.
  An unwind during builder execution therefore cannot leave the buffer partially
  mutated across a boundary.

- Decrypt-and-reparse is publish-after-complete: when decrypting we first extract
  the buffer, mutate it (length update, in-place decrypt), and only then construct
  a fresh Record from the fully transformed bytes. If a panic occurs mid-transformation,
  the new Record is not built and the previously-built Record is dropped; no
  consumer can observe a half-transformed record across an unwind boundary.

- Interior mutability is benign across unwind: the only interior mutability is
  AtomicBool "handled" flags. They are monotonic (false -> true). If an external
  caller catches a panic and continues, the worst effect is conservatively
  skipping work already done. This does not introduce memory unsafety or aliasing
  violations, and no invariants rely on "handled implies delivery".

Given the above, an unwind cannot leave Incoming in a state where broken
invariants are later observed across a catch_unwind boundary. Marking Incoming
as UnwindSafe is a sound assertion and clarifies behavior for callers.
*/
impl std::panic::UnwindSafe for Incoming {}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct TestHandler {
        classify_calls: usize,
        dropped_alerts: usize,
    }

    impl RecordHandler for TestHandler {
        fn pop_buffer(&mut self) -> Buf {
            Buf::new()
        }

        fn classify_record(&mut self, record: Record) -> Result<Option<Record>, Error> {
            self.classify_calls += 1;
            if record.record().content_type == ContentType::Alert {
                self.dropped_alerts += 1;
                return Ok(None);
            }
            Ok(Some(record))
        }

        fn is_peer_encryption_enabled(&self) -> bool {
            false
        }

        fn replay_check(&self, _seq: Sequence) -> bool {
            panic!("replay_check should not be called for plaintext tests");
        }

        fn replay_update(&mut self, _seq: Sequence) {
            panic!("replay_update should not be called for plaintext tests");
        }

        fn decryption_aad_and_nonce(&self, _dtls: &DTLSRecord, _buf: &[u8]) -> (Aad, Nonce) {
            panic!("decryption_aad_and_nonce should not be called for plaintext tests");
        }

        fn explicit_nonce_len(&self) -> usize {
            panic!("explicit_nonce_len should not be called for plaintext tests");
        }

        fn min_protected_fragment_len(&self) -> usize {
            panic!("min_protected_fragment_len should not be called for plaintext tests");
        }

        fn decrypt_data(
            &mut self,
            _ciphertext: &mut TmpBuf,
            _aad: Aad,
            _nonce: Nonce,
        ) -> Result<(), Error> {
            panic!("decrypt_data should not be called for plaintext tests");
        }
    }

    fn build_record(content_type: ContentType, epoch: u16, seq: u64, fragment: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(content_type.as_u8());
        out.extend_from_slice(&[0xFE, 0xFD]);
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&seq.to_be_bytes()[2..]);
        out.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
        out.extend_from_slice(fragment);
        out
    }

    #[test]
    fn parse_packet_filters_control_records_after_packet_validation() {
        let mut packet = Vec::new();
        packet.extend_from_slice(&build_record(ContentType::Alert, 0, 1, &[0x01, 0x00]));
        packet.extend_from_slice(&build_record(
            ContentType::ApplicationData,
            1,
            2,
            &[0xAA, 0xBB],
        ));

        let mut handler = TestHandler::default();
        let incoming = Incoming::parse_packet(&packet, &mut handler, None)
            .unwrap()
            .expect("application data record should remain");

        assert_eq!(handler.classify_calls, 2);
        assert_eq!(handler.dropped_alerts, 1);
        assert_eq!(incoming.records().len(), 1);
        assert_eq!(
            incoming.first().record().content_type,
            ContentType::ApplicationData
        );
        assert_eq!(incoming.first().record().sequence.epoch, 1);
    }

    /// First ciphertext byte that `ForgedRecordHandler` decrypts successfully.
    const AUTHENTIC: u8 = 0xAA;
    /// Sequence numbers from here up fail `ForgedRecordHandler`'s replay check.
    const REPLAYED: u64 = 1000;

    /// Peer encryption is on and every protected record whose first ciphertext
    /// byte is not `AUTHENTIC` fails decryption.
    #[derive(Default)]
    struct ForgedRecordHandler {
        decrypt_calls: usize,
    }

    impl RecordHandler for ForgedRecordHandler {
        fn pop_buffer(&mut self) -> Buf {
            Buf::new()
        }

        fn classify_record(&mut self, record: Record) -> Result<Option<Record>, Error> {
            Ok(Some(record))
        }

        fn is_peer_encryption_enabled(&self) -> bool {
            true
        }

        fn replay_check(&self, seq: Sequence) -> bool {
            seq.sequence_number < REPLAYED
        }

        fn replay_update(&mut self, _seq: Sequence) {}

        fn decryption_aad_and_nonce(&self, _dtls: &DTLSRecord, _buf: &[u8]) -> (Aad, Nonce) {
            (Aad(ArrayVec::new()), Nonce([0; 12]))
        }

        fn explicit_nonce_len(&self) -> usize {
            8
        }

        fn min_protected_fragment_len(&self) -> usize {
            24
        }

        fn can_discard_bad_protected_record(&self) -> bool {
            true
        }

        fn decrypt_data(
            &mut self,
            ciphertext: &mut TmpBuf,
            _aad: Aad,
            _nonce: Nonce,
        ) -> Result<(), Error> {
            self.decrypt_calls += 1;
            if ciphertext.as_ref()[0] != AUTHENTIC {
                return Err(Error::CryptoError("forged record".to_string()));
            }
            let len = ciphertext.len() - 16;
            ciphertext.truncate(len);
            Ok(())
        }
    }

    /// A minimum-size AES-GCM record: 8-byte explicit nonce, 16-byte tag.
    fn build_protected_record(seq: u64, first_ciphertext_byte: u8) -> Vec<u8> {
        let mut fragment = [0; 24];
        fragment[8] = first_ciphertext_byte;
        build_record(ContentType::ApplicationData, 1, seq, &fragment)
    }

    #[test]
    fn forged_records_stop_decrypting_after_the_failure_cap() {
        // 32 such records fill a 1200-byte datagram.
        let mut packet = Vec::new();
        for sequence in 0..32 {
            packet.extend_from_slice(&build_protected_record(sequence, 0));
        }

        let mut handler = ForgedRecordHandler::default();
        let incoming = Incoming::parse_packet(&packet, &mut handler, None)
            .expect("forged records are discarded silently");
        assert!(incoming.is_none());
        assert_eq!(handler.decrypt_calls, MAX_DECRYPT_FAILURES);
    }

    #[test]
    fn authenticated_records_before_the_failure_cap_are_kept() {
        // Replays are not decryption failures, successes do not reset the
        // count, and nothing after the fourth failure is read.
        let mut packet = Vec::new();
        for sequence in REPLAYED..REPLAYED + 4 {
            packet.extend_from_slice(&build_protected_record(sequence, AUTHENTIC));
        }
        for (sequence, first_byte) in [
            (0, AUTHENTIC),
            (1, 0),
            (2, AUTHENTIC),
            (3, 0),
            (4, 0),
            (5, 0),
            (6, AUTHENTIC),
        ] {
            packet.extend_from_slice(&build_protected_record(sequence, first_byte));
        }

        let mut handler = ForgedRecordHandler::default();
        let incoming = Incoming::parse_packet(&packet, &mut handler, None)
            .expect("forged records are discarded silently")
            .expect("the authenticated records remain");
        let kept: Vec<u64> = incoming
            .records()
            .iter()
            .map(|record| record.record().sequence.sequence_number)
            .collect();
        assert_eq!(kept, [0, 2]);
        assert_eq!(handler.decrypt_calls, 2 + MAX_DECRYPT_FAILURES);
    }
}
