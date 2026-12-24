use std::mem;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use super::queue::{QueueRx, QueueTx};
use crate::buffer::{Buf, BufferPool, TmpBuf};
use crate::crypto::{Aad, Iv, Nonce};
use crate::dtls12::context::{AuthMode, CryptoContext};
use crate::dtls12::incoming::{Incoming, Record, RecordHandler};
use crate::dtls12::message::{Body, HashAlgorithm, Header, MessageType, ProtocolVersion, Sequence};
use crate::dtls12::message::{ContentType, DTLSRecord, Dtls12CipherSuite, Handshake};
use crate::timer::ExponentialBackoff;
use crate::window::ReplayWindow;
use crate::{Config, Error, Output, SeededRng};

const MAX_DEFRAGMENT_PACKETS: usize = 50;

/// How far past the awaited handshake message a queued fragment may be. The
/// longest flight has five messages, which puts a peer at most four ahead. The
/// rest is margin.
const MAX_HANDSHAKE_SEQ_AHEAD: u16 = 8;

// Using debug_ignore_primary since CryptoContext doesn't implement Debug
pub struct Engine {
    config: Arc<Config>,

    /// Seedable random number generator for deterministic testing
    pub(crate) rng: SeededRng,

    /// Pool of buffers
    buffers_free: BufferPool,

    /// Counters for sending DTLSRecord during epoch 0.
    ///
    /// This is kept separate since resends might force us to
    /// "go back" to these sequence number even if we technically
    /// progressed to epoch 1.
    sequence_epoch_0: Sequence,

    /// Counters for epoch 1 and beyond.
    sequence_epoch_n: Sequence,

    /// Queue of incoming packets.
    queue_rx: QueueRx,

    /// Queue of outgoing packets.
    queue_tx: QueueTx,

    /// The cipher suite in use. Set by ServerHello.
    cipher_suite: Option<Dtls12CipherSuite>,

    /// Per-record explicit nonce length (from provider). 0 for ChaCha20, 8 for AES-GCM.
    explicit_nonce_len: usize,

    /// AEAD tag length (from provider).
    tag_len: usize,

    /// Cryptographic context for handling encryption/decryption
    pub(crate) crypto_context: CryptoContext,

    /// Whether the remote peer has enabled encryption
    peer_encryption_enabled: bool,

    /// Whether this engine is for a client (true) or server (false)
    is_client: bool,

    /// Expected peer handshake sequence number
    peer_handshake_seq_no: u16,

    /// Next handshake message sequence number for sending
    next_handshake_seq_no: u16,

    /// Handshakes collected for hash computation.
    ///
    /// NB: pub(crate) because we need to sign it in client.rs
    pub(crate) transcript: Buf,

    /// Anti-replay window state (per current epoch)
    replay: ReplayWindow,

    /// The records that have been sent in the current flight.
    flight_saved_records: Vec<Entry>,

    /// Flight backoff
    flight_backoff: ExponentialBackoff,

    /// Timeout for the current flight
    flight_timeout: Timeout,

    /// Cooldown for duplicate-triggered resends of the current flight.
    /// Disabled allows a resend; Unarmed and Armed suppress it. Expiry only
    /// allows another duplicate response, including after periodic retries stop.
    flight_dupe_timeout: Timeout,

    /// Global timeout for the entire connect operation.
    connect_timeout: Timeout,

    /// Whether we are ready to release application data from poll_output.
    release_app_data: bool,

    /// Whether any record from the peer has been decrypted. Before that, a
    /// decryption failure can mean that the two sides derived different keys and
    /// is reported. Afterwards the keys are known to be right, so a record that
    /// does not decrypt is noise and is discarded.
    peer_record_authenticated: bool,

    /// Whether the peer is known to have completed the handshake, i.e. to have
    /// received our final flight. A repeated plaintext handshake message then no
    /// longer triggers a retransmission of that flight.
    ///
    /// Two signals set it, one for each role:
    /// - the client completes by receiving the server's final flight, which the
    ///   server only sends after it received the client's;
    /// - the server receives authenticated application data, which the client
    ///   only sends after it received the server's final flight.
    peer_handshake_confirmed: bool,

    /// Set while parsing a datagram that repeats a plaintext handshake message
    /// from an earlier flight of the peer.
    resend_requested: bool,

    /// Whether a close_notify alert has been received from the peer.
    close_notify_received: bool,

    /// Whether [`Output::CloseNotify`] has already been emitted.
    close_notify_reported: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Timeout {
    Disabled,
    Unarmed,
    Armed(Instant),
}

#[derive(Debug)]
struct Entry {
    content_type: ContentType,
    epoch: u16,
    fragment: Buf,
}

impl Engine {
    pub fn new(config: Arc<Config>, auth: AuthMode) -> Self {
        let mut rng = SeededRng::new(config.rng_seed());

        let flight_backoff =
            ExponentialBackoff::new(config.flight_start_rto(), config.flight_retries(), &mut rng);

        let crypto_context = CryptoContext::new(auth, Arc::clone(&config));

        Self {
            config,
            rng,
            buffers_free: BufferPool::default(),
            sequence_epoch_0: Sequence::new(0),
            sequence_epoch_n: Sequence::new(1),
            queue_rx: QueueRx::new(),
            queue_tx: QueueTx::new(),
            cipher_suite: None,
            explicit_nonce_len: 0,
            tag_len: 0,
            crypto_context,
            peer_encryption_enabled: false,
            is_client: false,
            peer_handshake_seq_no: 0,
            next_handshake_seq_no: 0,
            transcript: Buf::new(),
            replay: ReplayWindow::new(),
            flight_saved_records: Vec::new(),
            flight_backoff,
            flight_timeout: Timeout::Unarmed,
            flight_dupe_timeout: Timeout::Disabled,
            connect_timeout: Timeout::Unarmed,
            release_app_data: false,
            peer_record_authenticated: false,
            peer_handshake_confirmed: false,
            resend_requested: false,
            close_notify_received: false,
            close_notify_reported: false,
        }
    }

    pub fn set_client(&mut self, is_client: bool) {
        self.is_client = is_client;
    }

    /// Take over a hybrid ClientHello that was already sent outside this engine, as
    /// message 0 in epoch-0 record 0.
    ///
    /// It enters the transcript, which has to match the server's when the server skips
    /// the HelloVerifyRequest. It is also kept as the current flight: a server repeats
    /// a HelloVerifyRequest only in answer to another ClientHello.
    pub fn inject_hybrid_client_hello(&mut self, handshake_fragment: &[u8]) {
        self.transcript.extend_from_slice(handshake_fragment);
        let mut fragment = self.buffers_free.pop();
        fragment.extend_from_slice(handshake_fragment);
        self.flight_saved_records.push(Entry {
            content_type: ContentType::Handshake,
            epoch: 0,
            fragment,
        });
        self.next_handshake_seq_no = 1;
        self.sequence_epoch_0.sequence_number += 1;
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Get a reference to the cipher suite
    pub fn cipher_suite(&self) -> Option<Dtls12CipherSuite> {
        self.cipher_suite
    }

    /// Total per-record AEAD overhead: explicit_nonce_len + tag_len.
    pub fn aead_overhead(&self) -> usize {
        self.explicit_nonce_len + self.tag_len
    }

    /// Is the given cipher suite allowed by configuration
    pub fn is_cipher_suite_allowed(&self, suite: Dtls12CipherSuite) -> bool {
        self.config
            .dtls12_cipher_suites()
            .any(|cs| cs.suite() == suite)
    }

    /// Get a reference to the crypto context
    pub fn crypto_context(&self) -> &CryptoContext {
        &self.crypto_context
    }

    /// Get a mutable reference to the crypto context
    pub fn crypto_context_mut(&mut self) -> &mut CryptoContext {
        &mut self.crypto_context
    }

    pub fn parse_packet(&mut self, packet: &[u8]) -> Result<(), Error> {
        let cs = self.cipher_suite;
        let parsed = Incoming::parse_packet(packet, self, cs);
        self.insert_parsed(parsed)
    }

    fn insert_parsed(&mut self, parsed: Result<Option<Incoming>, Error>) -> Result<(), Error> {
        // Taken before looking at the result, so that a datagram that fails to
        // parse cannot leave a request behind for the next one.
        let resend_requested = mem::take(&mut self.resend_requested);
        let incoming = parsed?;

        if resend_requested {
            self.flight_resend_on_dupe()?;
        }

        if let Some(incoming) = incoming {
            self.insert_incoming(incoming)?;
        }

        Ok(())
    }

    /// Insert a parsed datagram into the receive queue.
    fn insert_incoming(&mut self, incoming: Incoming) -> Result<(), Error> {
        // Before the place of the new entry is looked up.
        if self.queue_rx.len() >= self.config.max_queue_rx() {
            self.purge_handled_queue_rx();
        }

        // Dispatch to specialized handlers
        if incoming.first().first_handshake().is_some() {
            self.insert_incoming_handshake(incoming)
        } else {
            self.insert_incoming_non_handshake(incoming)
        }
    }

    fn insert_incoming_handshake(&mut self, incoming: Incoming) -> Result<(), Error> {
        let first_record = incoming.first();
        let handshake = first_record
            .first_handshake()
            .expect("caller ensures handshake");

        let key_current = (
            handshake.header.message_seq,
            handshake.header.fragment_offset,
        );

        // Drop old duplicates we've already processed - don't let them block newer messages.
        if handshake.header.message_seq < self.peer_handshake_seq_no {
            return self.insert_rest(incoming);
        }

        // Reject new handshakes after initial handshake is complete (renegotiation not supported).
        if self.release_app_data && handshake.header.message_seq >= self.peer_handshake_seq_no {
            return Err(Error::RenegotiationAttempt);
        }

        // No flight reaches this far past the message we wait for. Queued, the
        // fragment would hold its slot for the rest of the handshake.
        let seq_ahead = handshake
            .header
            .message_seq
            .saturating_sub(self.peer_handshake_seq_no);
        if seq_ahead > MAX_HANDSHAKE_SEQ_AHEAD {
            self.recycle_incoming(incoming);
            return Ok(());
        }

        let search_result = self.queue_rx.binary_search_by(|item| {
            let key_other = item
                .first()
                .first_handshake()
                .as_ref()
                .map(|h| (h.header.message_seq, h.header.fragment_offset))
                .unwrap_or((u16::MAX, u32::MAX));
            key_other.cmp(&key_current)
        });

        match search_result {
            Err(index) => {
                let sorts_before_last = index < self.queue_rx.len();
                let Some(index) = self.make_room(index, &incoming, sorts_before_last) else {
                    self.recycle_incoming(incoming);
                    return Ok(());
                };
                // Insert in order of handshake key
                self.queue_rx.insert(index, incoming);
            }
            Ok(index) => {
                let queued = self.queue_rx[index].first().first_handshake();
                let Some(replaced) = queued.filter(|queued| {
                    // It belongs to a message that was consumed but could not be parsed.
                    queued.is_handled()
                        // Or the rest of its message is missing, and this one has more.
                        || (queued.header.msg_type == handshake.header.msg_type
                            && queued.header.length == handshake.header.length
                            && queued.header.fragment_length < handshake.header.fragment_length)
                }) else {
                    // Nothing new in this handshake fragment
                    return self.insert_rest(incoming);
                };
                // Take the retransmission in its place.
                replaced.set_handled();
                let old = mem::replace(&mut self.queue_rx[index], incoming);
                // The other messages of the old datagram may still be needed: the
                // retransmission can have other boundaries.
                if let Some(pending) = old.into_pending() {
                    self.insert_incoming(pending)?;
                }
            }
        }

        Ok(())
    }

    /// Queue what a datagram has behind its first handshake message, for which there
    /// is no use. A peer can pack a flight that it repeats in another way, so the rest
    /// may be what is missing here.
    fn insert_rest(&mut self, incoming: Incoming) -> Result<(), Error> {
        if let Some(handshake) = incoming.first().first_handshake() {
            handshake.set_handled();
        }
        // Repetitions must not fill the queue.
        let messages = incoming.records().iter().flat_map(|r| r.handshakes());
        for handshake in messages.filter(|h| self.is_queued(h)) {
            handshake.set_handled();
        }
        match incoming.into_pending() {
            Some(rest) => self.insert_incoming(rest),
            None => Ok(()),
        }
    }

    /// Whether one queued fragment has all of this one.
    fn is_queued(&self, wanted: &Handshake) -> bool {
        let end = |h: &Handshake| h.header.fragment_offset + h.header.fragment_length;
        self.queue_rx
            .iter()
            .flat_map(|i| i.records().iter())
            .flat_map(|r| r.handshakes().iter())
            .any(|queued| {
                !queued.is_handled()
                    && queued.header.message_seq == wanted.header.message_seq
                    && queued.header.msg_type == wanted.header.msg_type
                    && queued.header.length == wanted.header.length
                    && queued.header.fragment_offset <= wanted.header.fragment_offset
                    && end(queued) >= end(wanted)
            })
    }

    /// Make room for `incoming`, which belongs at `index`. Returns where it belongs
    /// afterwards.
    ///
    /// Application data can arrive before the end of the handshake. A full queue gives
    /// up the last of it for a record that the handshake needs. Until the peer's keys
    /// are installed nothing queued is authenticated, so it may also give up its last
    /// entry for a fragment the handshake reaches sooner. Otherwise the result is
    /// `None`, and the caller drops the datagram, like one lost in transit.
    fn make_room(
        &mut self,
        index: usize,
        incoming: &Incoming,
        sorts_before_last: bool,
    ) -> Option<usize> {
        if self.queue_rx.len() < self.config.max_queue_rx() {
            return Some(index);
        }

        let is_app_data = |incoming: &Incoming| {
            incoming
                .records()
                .iter()
                .all(|r| r.record().content_type == ContentType::ApplicationData)
        };
        let evicted = if is_app_data(incoming) {
            None
        } else {
            let may_evict_last = sorts_before_last && !self.peer_encryption_enabled;
            let last = may_evict_last.then(|| self.queue_rx.len().saturating_sub(1));
            self.queue_rx.iter().rposition(is_app_data).or(last)
        };

        let Some(evicted) = evicted else {
            debug!(
                "Receive queue full (max {}): {:?}",
                self.config.max_queue_rx(),
                self.queue_rx
            );
            return None;
        };

        if let Some(evicted) = self.queue_rx.remove(evicted) {
            self.recycle_incoming(evicted);
        }

        Some(if evicted < index { index - 1 } else { index })
    }

    fn recycle_incoming(&mut self, incoming: Incoming) {
        for record in incoming.into_records() {
            self.buffers_free.push(record.into_buffer());
        }
    }

    fn insert_incoming_non_handshake(&mut self, incoming: Incoming) -> Result<(), Error> {
        let first = incoming.first();
        let seq_current = first.record().sequence;

        let search_result = self
            .queue_rx
            .binary_search_by_key(&seq_current, |item| item.first().record().sequence);

        match search_result {
            // Record order alone cannot justify evicting a queued handshake message.
            Err(index) => match self.make_room(index, &incoming, false) {
                Some(index) => self.queue_rx.insert(index, incoming),
                None => self.recycle_incoming(incoming),
            },
            Ok(_) => {
                // Duplicate record number. In epoch 0 that is a resend. In epoch 1
                // it is a copy that arrived before peer encryption was enabled:
                // the replay window only covers records that have been decrypted.
                trace!("Discarding duplicate record {:?}", seq_current);
            }
        }

        Ok(())
    }

    pub fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
        if self.connect_timeout == Timeout::Unarmed {
            debug!(
                "Connect timeout in: {:.03}s",
                self.config.handshake_timeout().as_secs_f32()
            );
            let timeout = now + self.config.handshake_timeout();
            self.connect_timeout = Timeout::Armed(timeout);
        }
        if self.flight_timeout == Timeout::Unarmed {
            debug!(
                "Flight timeout in: {:.03}s",
                self.flight_backoff.rto().as_secs_f32()
            );
            let timeout = now + self.flight_backoff.rto();
            self.flight_timeout = Timeout::Armed(timeout);
        }
        match self.flight_dupe_timeout {
            Timeout::Unarmed => {
                self.flight_dupe_timeout = Timeout::Armed(now + self.flight_backoff.rto());
            }
            Timeout::Armed(deadline) if now >= deadline => {
                self.flight_dupe_timeout = Timeout::Disabled;
            }
            _ => {}
        }

        // The connect timeout is the overall timeout for establishing the connection
        if let Timeout::Armed(connect_timeout) = self.connect_timeout {
            if now >= connect_timeout {
                return Err(Error::Timeout("connect"));
            }
        }

        // If there is no flight timeout, we have already checked the global connect timeout.
        let Timeout::Armed(flight_timeout) = self.flight_timeout else {
            return Ok(());
        };

        if now >= flight_timeout {
            if self.flight_backoff.can_retry() {
                self.flight_backoff.attempt(&mut self.rng);
                debug!(
                    "Re-arm flight timeout due to resend in {}",
                    self.flight_backoff.rto().as_secs_f32()
                );
                let timeout = now + self.flight_backoff.rto();
                self.flight_timeout = Timeout::Armed(timeout);
                self.flight_resend("flight timeout")?;
                self.flight_dupe_timeout = Timeout::Armed(timeout);
            } else {
                return Err(Error::Timeout("handshake"));
            }
        }

        Ok(())
    }

    pub fn poll_output<'a>(&mut self, buf: &'a mut [u8], now: Instant) -> Output<'a> {
        // Drain incoming queue of processed records.
        self.purge_handled_queue_rx();

        // First check if we have any decrypted app data.
        let buf = match self.poll_app_data(buf) {
            Ok(p) => return Output::ApplicationData(p),
            Err(b) => b,
        };

        if let Ok(p) = self.poll_packet_tx(buf) {
            return Output::Packet(p);
        }

        if self.close_notify_received && !self.close_notify_reported {
            self.close_notify_reported = true;
            return Output::CloseNotify;
        }

        let next_timeout = self.poll_timeout(now);

        Output::Timeout(next_timeout)
    }

    fn poll_app_data<'a>(&mut self, buf: &'a mut [u8]) -> Result<&'a [u8], &'a mut [u8]> {
        if !self.release_app_data {
            return Err(buf);
        }

        // Only authenticated records are ever released to the application.
        let unhandled = self
            .queue_rx
            .iter()
            .flat_map(|i| i.records().iter())
            .filter(|r| r.record().content_type == ContentType::ApplicationData)
            .filter(|r| r.is_decrypted() && !r.is_handled());

        for next in unhandled {
            next.set_handled();

            let fragment = next.record().fragment(next.buffer());
            let len = fragment.len();

            // The peer chooses the record size, so one that does not fit is
            // dropped like any other datagram that is too large to receive.
            if len > buf.len() {
                debug!(
                    "Discarding application data larger than the output buffer: {} > {}",
                    len,
                    buf.len()
                );
                continue;
            }

            buf[..len].copy_from_slice(fragment);
            return Ok(&buf[..len]);
        }

        Err(buf)
    }

    /// Free every entry that is fully handled, also behind one that is not.
    fn purge_handled_queue_rx(&mut self) {
        // Nothing reads a handshake message any more once application data is released.
        // One can only be here because it shares its datagram with application data.
        let release_app_data = self.release_app_data;
        let is_done = |r: &Record| {
            r.is_handled()
                || (release_app_data && r.record().content_type != ContentType::ApplicationData)
        };

        let mut index = 0;
        while let Some(entry) = self.queue_rx.get(index) {
            if entry.records().iter().all(is_done) {
                // unwrap: the entry was found at this index
                let incoming = self.queue_rx.remove(index).unwrap();
                self.recycle_incoming(incoming);
            } else {
                index += 1;
            }
        }
    }

    fn poll_packet_tx<'a>(&mut self, buf: &'a mut [u8]) -> Result<&'a [u8], &'a mut [u8]> {
        while let Some(p) = self.queue_tx.pop_front() {
            let len = p.len();

            if len > buf.len() {
                debug!(
                    "Discarding packet larger than the output buffer: {} > {}",
                    len,
                    buf.len()
                );
                continue;
            }

            buf[..len].copy_from_slice(&p);
            return Ok(&buf[..len]);
        }

        Err(buf)
    }

    fn poll_timeout(&self, now: Instant) -> Instant {
        match self.flight_dupe_timeout {
            Timeout::Disabled => self.poll_handshake_timeout(now),
            // Request an immediate handle_timeout(now) to arm the cooldown, and the
            // flight timer restarted with it, with fresh caller time. An armed
            // connection deadline must not hide them.
            Timeout::Unarmed => now,
            Timeout::Armed(deadline) => self.poll_handshake_timeout(now).min(deadline),
        }
    }

    fn poll_handshake_timeout(&self, now: Instant) -> Instant {
        // No timeouts, return a distant future
        if self.connect_timeout == Timeout::Disabled && self.flight_timeout == Timeout::Disabled {
            const DISTANT_FUTURE: Duration = Duration::from_secs(10 * 365 * 24 * 60 * 60);
            return now + DISTANT_FUTURE;
        }

        match (self.connect_timeout, self.flight_timeout) {
            // Keep this before the `(Armed, _)` arms. A new flight resets its timer to
            // Unarmed while the connection deadline stays armed. Returning that deadline
            // would hide the flight timer until the whole handshake has expired. Current
            // time asks for the handle_timeout call that arms it.
            (Timeout::Unarmed, _) | (_, Timeout::Unarmed) => now,
            (Timeout::Armed(c), Timeout::Armed(f)) => {
                if c < f {
                    c
                } else {
                    f
                }
            }
            (Timeout::Armed(c), _) => c,
            (_, Timeout::Armed(f)) => f,
            _ => now,
        }
    }

    pub fn flight_begin(&mut self, flight_no: u8) {
        debug!("Begin flight {}", flight_no);
        self.flight_backoff.reset(&mut self.rng);
        self.flight_clear_resends();
        self.flight_timeout = Timeout::Unarmed;
        self.flight_dupe_timeout = Timeout::Disabled;
    }

    /// Begin a flight that is resent only when the peer repeats its own.
    ///
    /// The server runs no timer for a HelloVerifyRequest (RFC 6347 §3.2.1).
    pub fn flight_begin_without_timer(&mut self, flight_no: u8) {
        self.flight_begin(flight_no);
        self.flight_timeout = Timeout::Disabled;
    }

    pub fn flight_stop_resend_timers(&mut self) {
        debug!("Stop connect and flight timeouts");
        self.flight_timeout = Timeout::Disabled;
        self.connect_timeout = Timeout::Disabled;

        // The server stops its timers right after sending its final flight, before
        // anything shows that the client received it, so only the client can tell
        // here that the peer has completed.
        if self.is_client {
            self.peer_handshake_confirmed = true;
            self.flight_dupe_timeout = Timeout::Disabled;
        }
    }

    fn flight_clear_resends(&mut self) {
        for entry in self.flight_saved_records.drain(..) {
            self.buffers_free.push(entry.fragment);
        }
    }

    fn flight_resend(&mut self, reason: &str) -> Result<(), Error> {
        debug!("Resending flight due to {}", reason);
        // For lifetime issues, we take the entries out of self
        let records = mem::take(&mut self.flight_saved_records);

        let result = records.iter().try_for_each(|entry| {
            self.create_record(entry.content_type, entry.epoch, false, |fragment| {
                fragment.extend_from_slice(&entry.fragment);
            })
        });

        // Put the entries back into self, also when a record could not be created,
        // so that a later resend still has the whole flight.
        self.flight_saved_records = records;

        result
    }

    /// Resend the current flight because the peer repeated an earlier one.
    fn flight_resend_on_dupe(&mut self) -> Result<(), Error> {
        if self.peer_handshake_confirmed || self.flight_dupe_timeout != Timeout::Disabled {
            return Ok(());
        }

        match self.flight_resend("dupe triggers resend") {
            Err(Error::TransmitQueueFull) => {
                // The peer repeats its flight again if it still needs ours.
                debug!("Not resending flight: transmit queue full");
            }
            result => result?,
        }

        self.flight_backoff.attempt(&mut self.rng);
        self.flight_dupe_timeout = Timeout::Unarmed;
        // Restart the regular flight timer too, so its old deadline cannot
        // produce another resend immediately after this one. Keep final-flight
        // periodic retries disabled; only the duplicate cooldown remains active.
        if self.flight_timeout != Timeout::Disabled {
            self.flight_timeout = Timeout::Unarmed;
        }

        Ok(())
    }

    pub fn has_complete_handshake(&mut self, wanted: MessageType) -> bool {
        self.has_complete_handshake_with_seq(wanted, self.peer_handshake_seq_no)
    }

    fn has_complete_handshake_with_seq(&mut self, wanted: MessageType, expected_seq: u16) -> bool {
        // The last sequence number is never consumed, so advancing past a consumed
        // message cannot overflow. A real handshake uses a handful of them.
        if expected_seq == u16::MAX {
            return false;
        }

        let mut fragments = self
            .queue_rx
            .iter()
            .flat_map(|i| i.records().iter())
            .skip_while(|r| r.is_handled())
            // Cap to MAX_DEFRAGMENT_PACKETS to avoid misbehaving peers
            .take(MAX_DEFRAGMENT_PACKETS)
            .flat_map(|r| r.handshakes().iter())
            // A later message of an earlier entry can come before this one, for
            // example when this one is a retransmission.
            .filter(|h| !h.is_handled() && h.header.message_seq == expected_seq)
            .peekable();

        let Some(first) = fragments.peek() else {
            return false;
        };

        if first.header.msg_type != wanted {
            return false;
        }

        let wanted_length = first.header.length;
        let mut last_fragment_end = 0;

        for h in fragments {
            // Overlap-tolerant, since a retransmission can be queued next to its
            // original: only reject if there's an actual gap
            if h.header.fragment_offset > last_fragment_end {
                return false;
            }
            last_fragment_end =
                last_fragment_end.max(h.header.fragment_offset + h.header.fragment_length);

            // Found the last fragment to complete the wanted handshake.
            if last_fragment_end == wanted_length {
                return true;
            }
        }

        false
    }

    pub fn next_handshake(
        &mut self,
        wanted: MessageType,
        defragment_buffer: &mut Buf,
    ) -> Result<Option<Handshake>, Error> {
        if !self.has_complete_handshake(wanted) {
            return Ok(None);
        }

        let expected_seq = self.peer_handshake_seq_no;
        let iter = self
            .queue_rx
            .iter()
            .flat_map(|i| i.records().iter())
            .flat_map(|r| r.handshakes().iter().map(move |h| (h, r.buffer())))
            .filter(|(h, _)| !h.is_handled() && h.header.message_seq == expected_seq);

        // This sets the handled flag on the handshake.
        // Passing Some(&mut self.transcript) to have defragment write to transcript
        // before creating the handshake, avoiding borrow conflicts.
        let handshake = Handshake::defragment(
            iter,
            defragment_buffer,
            self.cipher_suite,
            Some(&mut self.transcript),
        )?;

        // Move the expected seq_no along. This cannot overflow, see
        // has_complete_handshake_with_seq().
        self.peer_handshake_seq_no = handshake.header.message_seq + 1;

        Ok(Some(handshake))
    }

    /// Take the next plaintext record if it has this type.
    ///
    /// Protected records in front of it only wait for the peer's keys.
    pub(crate) fn next_record(&mut self, ctype: ContentType) -> Option<&Record> {
        let record = self
            .queue_rx
            .iter()
            .flat_map(|i| i.records().iter())
            .find(|r| !r.is_handled() && r.record().sequence.epoch == 0)?;

        if record.record().content_type != ctype {
            return None;
        }

        record.set_handled();

        Some(record)
    }

    /// Mark any pending ChangeCipherSpec records as handled and purge them.
    /// We can accumulate multiple ChangeCipherSpec due to resends. Since they
    /// don't have any Handshake message_seq and each resend gives a new DTLSRecord
    /// sequence number, we might have multiple.
    pub fn drop_pending_ccs(&mut self) {
        for incoming in self.queue_rx.iter() {
            for record in incoming.records().iter() {
                if record.record().content_type == ContentType::ChangeCipherSpec {
                    record.set_handled();
                }
            }
        }
    }

    /// Create a DTLS record and serialize it into a buffer
    pub fn create_record<F>(
        &mut self,
        content_type: ContentType,
        epoch: u16,
        save_fragment: bool,
        f: F,
    ) -> Result<(), Error>
    where
        F: FnOnce(&mut Buf),
    {
        let maybe_suite =
            if epoch >= 1 {
                Some(self.cipher_suite().ok_or_else(|| {
                    Error::UnexpectedMessage("No cipher suite selected".to_string())
                })?)
            } else {
                None
            };

        // Prepare the plaintext fragment
        let mut fragment = self.buffers_free.pop();

        // Let the caller fill the fragment (plaintext)
        f(&mut fragment);

        // Use this as a marker to know whether we are to record fragments for resends.
        if save_fragment {
            let mut clone = self.buffers_free.pop();
            clone.extend_from_slice(&fragment);
            self.flight_saved_records.push(Entry {
                content_type,
                epoch,
                fragment: clone,
            });
        }

        // Compute wire length of the record if serialized into a datagram
        // Record header (13) + handshake/change/app data bytes + AEAD overhead (if epoch >= 1)
        let overhead = if maybe_suite.is_some() {
            self.aead_overhead()
        } else {
            0
        };
        let record_wire_len = DTLSRecord::HEADER_LEN + fragment.len() + overhead;

        // Decide whether to append to the existing last datagram or create a new one
        let can_append = self
            .queue_tx
            .back()
            .map(|b| b.len() + record_wire_len <= self.config.mtu())
            .unwrap_or(false);

        // If we cannot append, ensure we have space for a new datagram
        if !can_append && self.queue_tx.len() >= self.config.max_queue_tx() {
            debug!(
                "Transmit queue full (max {}): {:?}",
                self.config.max_queue_tx(),
                self.queue_tx
            );
            return Err(Error::TransmitQueueFull);
        }

        // Sequence number to use for this record
        let sequence = if epoch == 0 {
            self.sequence_epoch_0
        } else {
            self.sequence_epoch_n
        };
        let length = fragment.len() as u16;

        // Handle encryption for epochs >= 1
        if epoch >= 1 {
            let suite = maybe_suite.expect("cipher suite must be set for encrypted epochs");

            // Get the fixed part of the IV
            let iv = if self.is_client {
                self.crypto_context.get_client_write_iv()
            } else {
                self.crypto_context.get_server_write_iv()
            };

            let Some(iv) = iv else {
                return Err(Error::CryptoError(format!(
                    "{} write IV not available",
                    if self.is_client { "Client" } else { "Server" }
                )));
            };

            let explicit_nonce_len = self.explicit_nonce_len;
            let mut explicit_nonce = [0u8; DTLSRecord::EXPLICIT_NONCE_LEN];
            let seq64 = ((sequence.epoch as u64) << 48) | sequence.sequence_number;
            let nonce = match explicit_nonce_len {
                0 => Nonce::xor(iv.as_12_bytes(), seq64),
                DTLSRecord::EXPLICIT_NONCE_LEN => {
                    explicit_nonce = self.rng.random();
                    Nonce::new(iv, &explicit_nonce)
                }
                _ => {
                    return Err(Error::CryptoError(format!(
                        "Unsupported DTLS 1.2 record_iv_len={} for {:?}",
                        explicit_nonce_len, suite
                    )));
                }
            };

            // DTLS 1.2 AEAD: AAD uses the plaintext length (DTLSCompressed.length).
            let aad = Aad::new_dtls12(content_type, sequence, length);

            // Encrypt the fragment in-place
            self.encrypt_data(&mut fragment, aad, nonce)?;
            let ctext_len = fragment.len();

            // For suites with a per-record nonce (e.g. AES-GCM), prefix it on the wire.
            if explicit_nonce_len > 0 {
                fragment.resize(explicit_nonce_len + ctext_len, 0);
                fragment.copy_within(0..ctext_len, explicit_nonce_len);
                fragment[..explicit_nonce_len]
                    .copy_from_slice(&explicit_nonce[..explicit_nonce_len]);
            }
        }

        // Build the record structure referencing the (possibly encrypted) fragment
        let record = DTLSRecord {
            content_type,
            version: ProtocolVersion::DTLS1_2,
            sequence,
            length: fragment.len() as u16,
            fragment_range: 0..fragment.len(),
        };

        // Increment the sequence number for the next transmission
        if epoch == 0 {
            self.sequence_epoch_0.sequence_number += 1;
        } else {
            self.sequence_epoch_n.sequence_number += 1;
        }

        // Serialize the record into the chosen datagram buffer
        if can_append {
            let last = self.queue_tx.back_mut().unwrap();
            record.serialize(&fragment, last);
        } else {
            let mut buffer = self.buffers_free.pop();
            buffer.clear();
            record.serialize(&fragment, &mut buffer);
            self.queue_tx.push_back(buffer);
        }

        // Return the fragment buffer to the pool
        self.buffers_free.push(fragment);

        Ok(())
    }

    /// Create a handshake message and wrap it in a DTLS record
    pub fn create_handshake<F>(&mut self, msg_type: MessageType, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut Buf, &mut Self) -> Result<(), Error>,
    {
        // Get a buffer for the handshake body
        let mut body_buffer = self.buffers_free.pop();

        // Let the callback fill the handshake body
        f(&mut body_buffer, self)?;

        // Create the handshake header with the next sequence number
        let handshake_header = Header {
            msg_type,
            length: body_buffer.len() as u32,
            message_seq: self.next_handshake_seq_no,
            fragment_offset: 0,
            fragment_length: body_buffer.len() as u32,
        };

        let mut buffer_full = self.buffers_free.pop();
        {
            let handshake = Handshake {
                header: handshake_header,
                body: Body::Fragment(0..body_buffer.len()),
                handled: AtomicBool::new(false),
            };
            // Serialize with body_buffer as source
            handshake.serialize(&body_buffer, &mut buffer_full);
        }
        self.transcript.extend_from_slice(&buffer_full);
        self.buffers_free.push(buffer_full);

        // Increment the sequence number for the next handshake message
        self.next_handshake_seq_no =
            self.next_handshake_seq_no.checked_add(1).ok_or_else(|| {
                Error::SecurityError("Handshake message sequence exhausted".to_string())
            })?;

        // We want to pack as much as possible into the outgoing datagram and
        // remain within the MTU. Fragment the handshake across records as needed.

        let epoch = msg_type.epoch();
        let total_len = body_buffer.len();
        let mut offset: usize = 0;

        // Handshake header is 12 bytes
        let handshake_header_len = 12usize;
        let aead_overhead = if epoch >= 1 {
            self.cipher_suite()
                .ok_or_else(|| Error::UnexpectedMessage("No cipher suite selected".to_string()))?;
            self.aead_overhead()
        } else {
            0
        };

        // At least one record must be created even if total_len == 0
        while offset < total_len || (total_len == 0 && offset == 0) {
            // How many bytes are already used in the current datagram (if any)?
            let already_used_in_current = self.queue_tx.back().map(|b| b.len()).unwrap_or(0);
            let available_in_current = self.config.mtu().saturating_sub(already_used_in_current);

            // Fixed overhead per handshake record on the wire:
            // DTLS record header + handshake header + AEAD overhead (if epoch >= 1)
            let fixed_overhead = DTLSRecord::HEADER_LEN + handshake_header_len + aead_overhead;

            // Prefer to pack into the current datagram. If the current one cannot fit even
            // the fixed overhead, we will start a fresh datagram and compute space again.
            let available_for_body = if available_in_current > fixed_overhead {
                // There is room for at least 1 byte of handshake body in the current datagram
                available_in_current - fixed_overhead
            } else {
                // Not enough space in the current datagram for any body bytes; start a fresh datagram
                self.config.mtu().saturating_sub(fixed_overhead)
            };

            // Remaining bytes from the handshake body we still need to send.
            let remaining_body_bytes = total_len.saturating_sub(offset);

            // For empty-body handshakes (e.g., ServerHelloDone), we still send a header-only record.
            let chunk_len = if total_len == 0 {
                0
            } else {
                remaining_body_bytes.min(available_for_body)
            };

            let frag_range = if chunk_len == 0 {
                0..0
            } else {
                offset..offset + chunk_len
            };

            let frag_handshake = Handshake {
                header: Header {
                    msg_type,
                    length: handshake_header.length,
                    message_seq: handshake_header.message_seq,
                    fragment_offset: offset as u32,
                    fragment_length: chunk_len as u32,
                },
                body: Body::Fragment(frag_range),
                handled: AtomicBool::new(false),
            };

            // Emit the record; packing into current datagram happens inside create_record
            self.create_record(ContentType::Handshake, epoch, true, |fragment| {
                // Serialize with body_buffer as source
                frag_handshake.serialize(&body_buffer, fragment);
            })?;

            if total_len == 0 {
                // Nothing more to send for empty-body handshake
                break;
            }

            offset += chunk_len;
        }

        // Return the buffer
        self.buffers_free.push(body_buffer);

        Ok(())
    }

    /// Release application data from the incoming queue
    pub fn release_application_data(&mut self) {
        self.release_app_data = true;
    }

    /// Whether a close_notify alert has been received from the peer.
    pub fn close_notify_received(&self) -> bool {
        self.close_notify_received
    }

    /// Discard all pending outgoing data.
    ///
    /// RFC 5246 §7.2.1: on receiving close_notify, discard any pending writes.
    pub fn discard_pending_writes(&mut self) {
        self.queue_tx.clear();
    }

    /// Abort the connection: flush all queued output, retransmission state, and
    /// disable timers so that no further packets are emitted.
    pub fn abort(&mut self) {
        self.queue_tx.clear();
        self.flight_saved_records.clear();
        self.flight_timeout = Timeout::Disabled;
        self.flight_dupe_timeout = Timeout::Disabled;
        self.connect_timeout = Timeout::Disabled;
    }

    /// Pop a buffer from the buffer pool for temporary use
    pub(crate) fn pop_buffer(&mut self) -> Buf {
        self.buffers_free.pop()
    }

    /// Return a buffer to the buffer pool
    pub(crate) fn push_buffer(&mut self, buf: Buf) {
        self.buffers_free.push(buf);
    }

    /// Encrypt data appropriate for the role (client or server)
    fn encrypt_data(&mut self, plaintext: &mut Buf, aad: Aad, nonce: Nonce) -> Result<(), Error> {
        if self.is_client {
            self.crypto_context
                .encrypt_client_to_server(plaintext, aad, nonce)
                .map_err(|e| Error::CryptoError(format!("Client encryption failed: {}", e)))
        } else {
            self.crypto_context
                .encrypt_server_to_client(plaintext, aad, nonce)
                .map_err(|e| Error::CryptoError(format!("Server encryption failed: {}", e)))
        }
    }

    /// Decrypt data appropriate for the role (client or server)
    pub fn decrypt_data(
        &mut self,
        ciphertext: &mut TmpBuf,
        aad: Aad,
        nonce: Nonce,
    ) -> Result<(), Error> {
        if self.is_client {
            self.crypto_context
                .decrypt_server_to_client(ciphertext, aad, nonce)
                .map_err(|e| Error::CryptoError(format!("Client decryption failed: {}", e)))
        } else {
            self.crypto_context
                .decrypt_client_to_server(ciphertext, aad, nonce)
                .map_err(|e| Error::CryptoError(format!("Server decryption failed: {}", e)))
        }
    }

    /// Reset server handshake state after sending HelloVerifyRequest.
    ///
    /// Per RFC 6347 §4.2.2, the HelloVerifyRequest exchange is stateless. After sending
    /// HVR, the server expects a fresh ClientHello containing the cookie with message_seq=1.
    ///
    /// The message flow per RFC 6347 §4.2.2:
    ///   ClientHello (seq=0)  ------>
    ///                    <------  HelloVerifyRequest (seq=0)
    ///   ClientHello (seq=1)  ------>  (with cookie)
    ///                    <------  ServerHello (seq=1)
    pub fn reset_server_for_hello_verify_request(&mut self) {
        self.transcript.clear();
        // Per RFC 6347 §4.2.2, the next ClientHello (with cookie) has message_seq=1.
        // We keep peer_handshake_seq_no at 1 (already incremented after first ClientHello).
        // Clear queued incoming handshakes so the next ClientHello (with cookie)
        // isn't rejected as a duplicate of the first ClientHello (without cookie).
        self.queue_rx.clear();
        // Note: Don't clear flight_saved_records here - the HelloVerifyRequest is resent
        // when the client repeats its first ClientHello, until we receive the valid one with cookie.
        // The flight_begin(4) call when processing the cookie-bearing ClientHello will
        // clear the old records.
    }

    /// Reset client handshake state after receiving HelloVerifyRequest.
    ///
    /// Per RFC 6347 §4.2.2, the client sends the next ClientHello (with cookie) using
    /// message_seq=1. The transcript is cleared because the initial ClientHello and
    /// HelloVerifyRequest are not part of the handshake transcript per RFC 6347 §4.2.1.
    ///
    /// Note: next_handshake_seq_no is already 1 after sending the first ClientHello,
    /// so we don't reset it - the next ClientHello will correctly have message_seq=1.
    pub fn reset_client_for_hello_verify_request(&mut self) {
        self.transcript.clear();
        // Note: next_handshake_seq_no stays at 1 - the next ClientHello (with cookie)
        // will have message_seq=1 per RFC 6347 §4.2.2.
        // Note: peer_handshake_seq_no stays at 1 - the next message from server
        // (ServerHello) will have message_seq=1 per RFC 6347 §4.2.2.
    }

    pub fn transcript_hash(&self, algorithm: HashAlgorithm, out: &mut Buf) {
        let mut hash = self.crypto_context.create_hash(algorithm);
        hash.update(&self.transcript);
        hash.clone_and_finalize(out);
    }

    pub fn transcript(&self) -> &[u8] {
        &self.transcript
    }

    pub fn set_cipher_suite(&mut self, cipher_suite: Dtls12CipherSuite) {
        // Look up AEAD record parameters from the provider (single source of truth)
        let provider_suite = self
            .crypto_context
            .provider()
            .cipher_suites
            .iter()
            .find(|cs| cs.suite() == cipher_suite)
            .expect("cipher suite must be in provider");
        self.explicit_nonce_len = provider_suite.explicit_nonce_len();
        self.tag_len = provider_suite.tag_len();
        self.cipher_suite = Some(cipher_suite);
    }

    /// Whether the peer's records are expected to be protected.
    pub fn is_peer_encryption_enabled(&self) -> bool {
        self.peer_encryption_enabled
    }

    /// Expect every record from the peer to be protected from now on.
    ///
    /// Protected records that arrived early are decrypted here. An error means that
    /// none of them could be decrypted; peer encryption is enabled regardless.
    pub fn enable_peer_encryption(&mut self) -> Result<(), Error> {
        debug!("Peer encryption enabled");
        self.peer_encryption_enabled = true;

        // Plaintext records still in the queue belong to the epoch that just ended.
        let queued = mem::take(&mut *self.queue_rx);
        let mut first_error = None;

        for incoming in queued {
            let mut decrypt_failures = 0;
            let cs = self.cipher_suite;

            for record in incoming.into_records() {
                let is_pending = !record.is_handled() && record.record().sequence.epoch == 1;
                let buf = record.into_buffer();

                if is_pending {
                    let parsed =
                        Incoming::parse_with_failures(&buf, self, cs, &mut decrypt_failures);
                    match self.insert_parsed(parsed) {
                        Ok(()) => {}
                        // A fatal alert that was authenticated.
                        Err(e @ Error::SecurityError(_)) => return Err(e),
                        // One bad record must not take the others with it.
                        Err(e) => {
                            debug!("Discarding queued record: {}", e);
                            if first_error.is_none() {
                                first_error = Some(e);
                            }
                        }
                    }
                }

                self.buffers_free.push(buf);
            }
        }

        match first_error {
            Some(e) if !self.peer_record_authenticated => Err(e),
            _ => Ok(()),
        }
    }

    fn peer_iv(&self) -> Iv {
        if self.is_client {
            self.crypto_context
                .get_server_write_iv()
                .expect("Server write IV not available - keys not derived yet")
        } else {
            self.crypto_context
                .get_client_write_iv()
                .expect("Client write IV not available - keys not derived yet")
        }
    }

    pub fn decryption_aad_and_nonce(&self, dtls: &DTLSRecord, buf: &[u8]) -> (Aad, Nonce) {
        // DTLS 1.2 AEAD: AAD uses the plaintext length. Recover plaintext length
        // from the record header by subtracting this suite's wire overhead.
        let plaintext_len = dtls.length.saturating_sub(self.aead_overhead() as u16);
        let aad = Aad::new_dtls12(dtls.content_type, dtls.sequence, plaintext_len);
        let iv = self.peer_iv();
        let seq64 = ((dtls.sequence.epoch as u64) << 48) | dtls.sequence.sequence_number;
        let nonce = match self.explicit_nonce_len {
            0 => Nonce::xor(iv.as_12_bytes(), seq64),
            DTLSRecord::EXPLICIT_NONCE_LEN => Nonce::new(iv, dtls.nonce(buf)),
            len => Nonce::new(iv, dtls.nonce_with_len(buf, len)),
        };
        (aad, nonce)
    }

    pub fn generate_verify_data(&mut self, is_client: bool) -> Result<[u8; 12], Error> {
        let Some(suite) = self.cipher_suite() else {
            return Err(Error::UnexpectedMessage(
                "No cipher suite selected".to_string(),
            ));
        };
        let algorithm = suite.hash_algorithm();
        let mut handshake_hash = self.buffers_free.pop();
        self.transcript_hash(algorithm, &mut handshake_hash);

        let suite_hash = suite.hash_algorithm();
        let mut out = self.buffers_free.pop();
        let mut scratch = self.buffers_free.pop();
        let verify_data_vec = self
            .crypto_context()
            .generate_verify_data(
                &handshake_hash,
                is_client,
                suite_hash,
                &mut out,
                &mut scratch,
            )
            .map_err(|e| Error::CryptoError(format!("Failed to generate verify data: {}", e)))?;

        if verify_data_vec.len() != 12 {
            return Err(Error::CryptoError("Invalid verify data length".to_string()));
        }

        let mut verify_data = [0u8; 12];
        verify_data.copy_from_slice(&verify_data_vec);

        self.buffers_free.push(handshake_hash);
        self.buffers_free.push(out);
        self.buffers_free.push(scratch);

        Ok(verify_data)
    }
}

impl RecordHandler for Engine {
    fn pop_buffer(&mut self) -> Buf {
        Engine::pop_buffer(self)
    }

    fn classify_record(&mut self, mut record: Record) -> Result<Option<Record>, Error> {
        let content_type = record.record().content_type;
        let is_plaintext_epoch = record.record().sequence.epoch == 0;

        if is_plaintext_epoch && self.peer_encryption_enabled {
            // The peer protects everything it sends after its ChangeCipherSpec, so a
            // plaintext record is stale at best, whatever its type. Queuing one would
            // leave an entry that nothing consumes.
            //
            // A repeated handshake message still tells us that the peer may be
            // missing our last flight.
            if record
                .first_handshake()
                .and_then(|handshake| handshake.dupe_triggers_resend())
                .is_some_and(|seq| seq < self.peer_handshake_seq_no)
            {
                self.resend_requested = true;
            }

            self.push_buffer(record.into_buffer());
            return Ok(None);
        }

        if is_plaintext_epoch && content_type == ContentType::Alert {
            let fatal_description = {
                let fragment = record.record().fragment(record.buffer());
                (fragment.len() >= 2 && fragment[0] == 2).then(|| fragment[1])
            };
            self.push_buffer(record.into_buffer());

            if let Some(description) = fatal_description {
                return Err(Error::SecurityError(format!(
                    "Received fatal alert: level=2, description={}",
                    description
                )));
            }

            return Ok(None);
        }

        if !is_plaintext_epoch && self.peer_encryption_enabled && content_type == ContentType::Alert
        {
            let alert = {
                let fragment = record.record().fragment(record.buffer());
                (fragment.len() >= 2).then(|| (fragment[0], fragment[1]))
            };
            self.push_buffer(record.into_buffer());

            if let Some((level, description)) = alert {
                if description == 0 {
                    self.close_notify_received = true;
                    return Ok(None);
                }

                if level == 2 {
                    return Err(Error::SecurityError(format!(
                        "Received fatal alert: level={}, description={}",
                        level, description
                    )));
                }
            }

            return Ok(None);
        }

        // Only queue what something consumes in the current phase.
        let keep = if is_plaintext_epoch {
            match content_type {
                // Repeats of consumed messages are dropped one at a time, so that they
                // do not take the rest of their datagram with them. Some of them mean
                // that the peer is missing our flight.
                ContentType::Handshake => {
                    let next_seq = self.peer_handshake_seq_no;
                    self.resend_requested |= record
                        .first_handshake()
                        .and_then(|handshake| handshake.dupe_triggers_resend())
                        .is_some_and(|seq| seq < next_seq);
                    record.retain_handshakes(|h| h.header.message_seq >= next_seq);
                    record.first_handshake().is_some()
                }
                ContentType::ChangeCipherSpec => true,
                _ => false,
            }
        } else if !self.peer_encryption_enabled {
            // Protected records that arrive before the ChangeCipherSpec stay queued
            // for re-parsing in enable_peer_encryption().
            matches!(
                content_type,
                ContentType::Handshake | ContentType::ApplicationData | ContentType::Alert
            )
        } else {
            match content_type {
                // Repeats of consumed messages are dropped one record at a time, so
                // that they do not take the rest of their datagram with them.
                ContentType::Handshake => record
                    .handshakes()
                    .iter()
                    .any(|h| h.header.message_seq >= self.peer_handshake_seq_no),
                ContentType::ApplicationData => !self.close_notify_received,
                _ => false,
            }
        };

        if !keep {
            self.push_buffer(record.into_buffer());
            return Ok(None);
        }

        Ok(Some(record))
    }

    fn is_peer_encryption_enabled(&self) -> bool {
        self.peer_encryption_enabled
    }

    fn replay_check(&self, seq: Sequence) -> bool {
        // Only epoch 1 (encrypted) records reach here; epoch 0 records are
        // returned early by the DTLS 1.2 incoming parser.
        self.replay.check(seq.sequence_number)
    }

    fn replay_update(&mut self, seq: Sequence) {
        self.replay.update(seq.sequence_number);
    }

    fn note_decrypted_record(&mut self, content_type: ContentType) {
        self.peer_record_authenticated = true;

        // The server releases application data once it has sent its final flight.
        if content_type == ContentType::ApplicationData && self.release_app_data {
            self.peer_handshake_confirmed = true;
            self.flight_dupe_timeout = Timeout::Disabled;
        }
    }

    fn decryption_aad_and_nonce(&self, dtls: &DTLSRecord, buf: &[u8]) -> (Aad, Nonce) {
        Engine::decryption_aad_and_nonce(self, dtls, buf)
    }

    fn explicit_nonce_len(&self) -> usize {
        self.explicit_nonce_len
    }

    fn min_protected_fragment_len(&self) -> usize {
        self.aead_overhead()
    }

    fn can_discard_bad_protected_record(&self) -> bool {
        self.peer_record_authenticated
    }

    fn decrypt_data(
        &mut self,
        ciphertext: &mut TmpBuf,
        aad: Aad,
        nonce: Nonce,
    ) -> Result<(), Error> {
        Engine::decrypt_data(self, ciphertext, aad, nonce)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn poll_packets(engine: &mut Engine, now: Instant) -> (usize, Instant) {
        let mut packets = 0;
        let mut output = [0; 2048];
        loop {
            match engine.poll_output(&mut output, now) {
                Output::Packet(_) => packets += 1,
                Output::Timeout(deadline) => return (packets, deadline),
                _ => panic!("unexpected engine output"),
            }
        }
    }

    /// An empty plaintext ServerHelloDone.
    fn duplicate_handshake(seq: u16) -> Vec<u8> {
        let mut packet = vec![22, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 1, 0, 12, 14, 0, 0, 0];
        packet.extend_from_slice(&seq.to_be_bytes());
        packet.extend_from_slice(&[0; 6]);
        packet
    }

    fn queued_messages(engine: &Engine) -> Vec<u16> {
        engine
            .queue_rx
            .iter()
            .filter_map(|incoming| incoming.first().first_handshake())
            .map(|handshake| handshake.header.message_seq)
            .collect()
    }

    fn engine_with_queue(max_queue_rx: usize) -> Engine {
        let config = Config::builder()
            .max_queue_rx(max_queue_rx)
            .build()
            .expect("valid config");
        Engine::new(Arc::new(config), AuthMode::Psk)
    }

    fn resend_engine(now: Instant) -> Engine {
        let config = Config::builder()
            .dangerously_set_rng_seed(42)
            .build()
            .expect("valid config");
        let mut engine = Engine::new(Arc::new(config), AuthMode::Psk);
        engine.peer_handshake_seq_no = 3;
        engine.flight_begin(4);
        engine
            .create_record(ContentType::ChangeCipherSpec, 0, true, |buf| buf.push(1))
            .expect("save a flight");
        assert_eq!(poll_packets(&mut engine, now).0, 1);
        engine.handle_timeout(now).expect("arm flight timer");
        assert_eq!(poll_packets(&mut engine, now).0, 0);
        engine
    }

    #[test]
    fn duplicate_resend_restarts_backoff_and_suppresses_other_old_messages() {
        let now = Instant::now();
        let mut engine = resend_engine(now);
        let initial_deadline = poll_packets(&mut engine, now).1;
        let resend_at = initial_deadline - Duration::from_millis(1);
        engine.handle_timeout(resend_at).expect("advance time");
        assert_eq!(poll_packets(&mut engine, resend_at).0, 0);

        engine
            .parse_packet(&duplicate_handshake(1))
            .expect("first duplicate");
        assert_eq!(poll_packets(&mut engine, resend_at), (1, resend_at));
        engine
            .handle_timeout(resend_at)
            .expect("arm resend backoff");
        let (packets, deadline) = poll_packets(&mut engine, resend_at);
        assert_eq!(packets, 0);
        assert!(deadline > initial_deadline + Duration::from_secs(1));

        for seq in [1, 2, 1, 2] {
            engine
                .parse_packet(&duplicate_handshake(seq))
                .expect("further duplicate");
            assert_eq!(poll_packets(&mut engine, resend_at), (0, deadline));
        }
        engine
            .handle_timeout(initial_deadline)
            .expect("old deadline is cancelled");
        assert_eq!(poll_packets(&mut engine, initial_deadline), (0, deadline));
        engine
            .handle_timeout(deadline)
            .expect("retry at new deadline");
        let (packets, next_deadline) = poll_packets(&mut engine, deadline);
        assert_eq!(packets, 1);
        assert!(next_deadline - deadline > deadline - resend_at);
        engine
            .parse_packet(&duplicate_handshake(2))
            .expect("duplicate after timer resend");
        assert_eq!(poll_packets(&mut engine, deadline), (0, next_deadline));

        engine.flight_begin(6);
        engine
            .create_record(ContentType::ChangeCipherSpec, 0, true, |buf| buf.push(1))
            .expect("save new flight");
        assert_eq!(poll_packets(&mut engine, deadline).0, 1);
        engine
            .parse_packet(&duplicate_handshake(2))
            .expect("new flight duplicate");
        assert_eq!(poll_packets(&mut engine, deadline).0, 1);
    }

    #[test]
    fn final_flight_duplicates_back_off_without_periodic_retransmissions() {
        let now = Instant::now();
        let mut engine = resend_engine(now);
        engine.flight_stop_resend_timers();
        poll_packets(&mut engine, now);

        engine
            .parse_packet(&duplicate_handshake(1))
            .expect("first final-flight duplicate");
        assert_eq!(poll_packets(&mut engine, now), (1, now));
        engine
            .handle_timeout(now)
            .expect("arm final-flight cooldown");
        let (packets, deadline) = poll_packets(&mut engine, now);
        assert_eq!(packets, 0);
        assert!(deadline < now + Duration::from_secs(10));
        engine
            .parse_packet(&duplicate_handshake(2))
            .expect("further final-flight duplicate");
        assert_eq!(poll_packets(&mut engine, now), (0, deadline));

        engine.handle_timeout(deadline).expect("expire cooldown");
        assert_eq!(poll_packets(&mut engine, deadline).0, 0);
        engine
            .parse_packet(&duplicate_handshake(2))
            .expect("retry after cooldown");
        assert_eq!(poll_packets(&mut engine, deadline), (1, deadline));
        engine
            .handle_timeout(deadline)
            .expect("arm longer cooldown");
        let (packets, next_deadline) = poll_packets(&mut engine, deadline);
        assert_eq!(packets, 0);
        assert!(next_deadline - deadline > deadline - now);
    }

    #[test]
    fn fragment_too_far_ahead_is_not_queued() {
        let mut engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
        engine.peer_handshake_seq_no = 2;
        let furthest = 2 + MAX_HANDSHAKE_SEQ_AHEAD;

        engine
            .parse_packet(&duplicate_handshake(furthest + 1))
            .expect("discard fragment no flight reaches");
        assert!(engine.queue_rx.is_empty());

        engine
            .parse_packet(&duplicate_handshake(furthest))
            .expect("queue last fragment a flight reaches");
        assert_eq!(engine.queue_rx.len(), 1);
    }

    #[test]
    fn longer_retransmission_takes_the_place_of_a_fragment() {
        let mut engine = Engine::new(Arc::new(Config::default()), AuthMode::Psk);
        // The first `length` bytes of a message of `total` bytes.
        let start = |total: u8, length: u8| {
            let mut packet = vec![22, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 1, 0, 12 + length];
            packet.extend_from_slice(&[14, 0, 0, total, 0, 0, 0, 0, 0, 0, 0, length]);
            packet.resize(packet.len() + usize::from(length), 0);
            packet
        };
        let mut deliver = |total: u8, length: u8| {
            engine
                .parse_packet(&start(total, length))
                .expect("queue or drop fragment");
            assert_eq!(engine.queue_rx.len(), 1);
            let queued = engine.queue_rx[0].first().first_handshake().unwrap();
            queued.header.fragment_length
        };

        assert_eq!(deliver(4, 2), 2);
        assert_eq!(deliver(4, 1), 2, "it has less");
        assert_eq!(deliver(9, 3), 2, "it is of another message");
        assert_eq!(deliver(4, 4), 4);
        assert!(engine.has_complete_handshake(MessageType::ServerHelloDone));
    }

    #[test]
    fn full_queue_keeps_fragments_needed_first() {
        let mut engine = engine_with_queue(2);
        engine.peer_handshake_seq_no = 2;
        for seq in [4, 5] {
            engine
                .parse_packet(&duplicate_handshake(seq))
                .expect("fill the queue");
        }

        // Later than everything queued, so there is nothing to give up for it.
        engine
            .parse_packet(&duplicate_handshake(6))
            .expect("drop fragment that does not fit");
        // Needed before the last entry, which makes way.
        engine
            .parse_packet(&duplicate_handshake(3))
            .expect("queue fragment needed sooner");

        assert_eq!(queued_messages(&engine), [3, 4]);
    }

    #[test]
    fn full_queue_keeps_fragment_when_other_record_arrives() {
        let mut engine = engine_with_queue(2);
        let mut fragment = duplicate_handshake(1);
        fragment[10] = 5; // record sequence
        engine.parse_packet(&fragment).expect("queue fragment");

        // Both sort before the fragment by record sequence. The second one
        // finds the queue full.
        for record_seq in [0, 1] {
            let change_cipher_spec = [20, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, record_seq, 0, 1, 1];
            engine
                .parse_packet(&change_cipher_spec)
                .expect("queue or drop record");
        }

        assert_eq!(queued_messages(&engine), [1]);
        assert_eq!(engine.queue_rx.len(), 2);
    }

    #[test]
    fn full_queue_keeps_its_entries_once_peer_keys_are_installed() {
        let mut engine = engine_with_queue(1);
        engine
            .parse_packet(&duplicate_handshake(1))
            .expect("fill the queue");
        engine.peer_encryption_enabled = true;

        engine
            .parse_packet(&duplicate_handshake(0))
            .expect("drop plaintext message");
        assert_eq!(queued_messages(&engine), [1]);
    }

    #[test]
    fn full_queue_gives_up_application_data_for_the_handshake() {
        let mut engine = engine_with_queue(2);
        // Protected records that arrive before the ChangeCipherSpec.
        for record_seq in [1, 2] {
            engine
                .parse_packet(&[23, 0xFE, 0xFD, 0, 1, 0, 0, 0, 0, 0, record_seq, 0, 1, 0xA5])
                .expect("queue application data");
        }

        engine
            .parse_packet(&[20, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 7, 0, 1, 1])
            .expect("queue ChangeCipherSpec");
        assert_eq!(engine.queue_rx.len(), 2);
        assert!(
            engine.next_record(ContentType::ChangeCipherSpec).is_some(),
            "the ChangeCipherSpec takes the place of application data"
        );
    }
}
