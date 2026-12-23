//! Request DATA relayed to a native HTTP/3 backend is batched from the chunks
//! the client has already delivered, never by waiting for more, and a batch
//! behaves like the separate sends it replaces.
//!
//! The first group drives the production batching rule (`H3UploadBatch` and
//! `may_join_batch`) over a scripted client. The second drives the production
//! write of a batch over a scripted backend stream on a paused clock, and
//! compares it with the same chunks sent one by one. On-the-wire proof:
//! `functional_h3_upload_*` in `functional_protocol_h3_request_body_test.rs`.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::{Buf, Bytes};
use ferrum_edge::_test_support::{
    H3RequestBodyLength, NativeH3UploadEndForTest as UploadEnd,
    await_native_h3_upload_write_for_test,
};
use ferrum_edge::http3::upload_batch::{
    H3_UPLOAD_BATCH_MAX_BYTES, H3_UPLOAD_BATCH_MAX_CHUNKS, H3BackendData, H3UploadAccount,
    H3UploadBatch, may_join_batch,
};
use ferrum_edge::plugins::mesh::prometheus_helpers::{GrpcMessageFraming, GrpcMessageTap};
use ferrum_edge::proxy::auth_lifetime::{
    StreamAuthDeadline, StreamAuthProtocolFamily, StreamAuthTermination, StreamAuthTerminationLatch,
};
use tokio::time::Instant;

/// One poll of the scripted client.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Read {
    Data(Bytes),
    End,
    Reset,
}

fn data(len: usize, fill: u8) -> Read {
    Read::Data(Bytes::from(vec![fill; len]))
}

/// What one relay pass did with the reads that were ready.
#[derive(Debug)]
struct Relayed {
    /// The one write for the backend.
    sent: H3BackendData,
    /// The read that ended the batch, to be handled after the write.
    carried: Option<Read>,
    /// Reads left with the client.
    unread: usize,
    total: usize,
}

/// Batch `first` with the `ready` reads, under a declared length and a body
/// ceiling. Running out of `ready` is the client having nothing more yet.
fn relay(first: Bytes, ready: &[Read], declared: Option<u64>, max_body_bytes: usize) -> Relayed {
    let mut ready: VecDeque<Read> = ready.iter().cloned().collect();
    let mut length = H3RequestBodyLength::new(declared);
    length.on_data(first.len()).expect("the first chunk fits");
    let mut total = first.len();
    let mut batch = H3UploadBatch::new(first);
    let carried = batch.top_up(
        || ready.pop_front(),
        |read, room| match read {
            Read::Data(chunk)
                if may_join_batch(chunk.len(), room, &mut length, &mut total, max_body_bytes) =>
            {
                Ok(chunk)
            }
            read => Err(read),
        },
    );
    let bytes = AtomicU64::new(0);
    let (sent, _) = H3UploadAccount::new(&bytes, None).begin(batch);
    Relayed {
        sent,
        carried,
        unread: ready.len(),
        total,
    }
}

#[test]
fn ready_chunks_merge_in_order_and_an_idle_client_flushes_the_batch() {
    let relayed = relay(
        Bytes::from_static(b"one "),
        &[
            Read::Data(Bytes::from_static(b"two ")),
            Read::Data(Bytes::from_static(b"three")),
        ],
        None,
        0,
    );
    assert_eq!(relayed.sent.chunk(), b"one two three");
    assert_eq!(relayed.carried, None);
    assert_eq!(relayed.total, 13);
}

#[test]
fn a_lone_chunk_is_sent_as_it_arrived_without_a_copy() {
    let chunk = Bytes::from(vec![7u8; 1_400]);
    let source = chunk.as_ptr();
    let relayed = relay(chunk, &[], None, 0);
    assert_eq!(relayed.sent.remaining(), 1_400);
    assert_eq!(
        relayed.sent.chunk().as_ptr(),
        source,
        "a lone chunk must not be copied"
    );

    // The end of the body right behind it does not force a copy either.
    let chunk = Bytes::from(vec![7u8; 1_400]);
    let source = chunk.as_ptr();
    let relayed = relay(chunk, &[Read::End], None, 0);
    assert_eq!(relayed.sent.chunk().as_ptr(), source);
    assert_eq!(relayed.carried, Some(Read::End));
}

#[test]
fn chunks_merge_only_up_to_the_cap_and_a_larger_read_passes_whole() {
    let packets: Vec<Read> = std::iter::repeat_n(data(1_400, 1), 64).collect();
    let relayed = relay(Bytes::from(vec![0u8; 1_400]), &packets, None, 0);
    let whole_chunks = H3_UPLOAD_BATCH_MAX_BYTES / 1_400;
    assert_eq!(relayed.sent.remaining(), whole_chunks * 1_400);
    // The chunk that did not fit is carried whole, and nothing behind it is read.
    assert_eq!(relayed.carried, Some(data(1_400, 1)));
    assert_eq!(relayed.unread, 64 - whole_chunks);
    assert_eq!(relayed.total, relayed.sent.remaining());

    // The cap limits what is merged, not what is sent: a batch that is exactly
    // full, and a first chunk larger than the cap, stop reading at once.
    for len in [H3_UPLOAD_BATCH_MAX_BYTES, H3_UPLOAD_BATCH_MAX_BYTES + 1] {
        let relayed = relay(Bytes::from(vec![0u8; len]), &[data(1, 1)], None, 0);
        assert_eq!(relayed.sent.remaining(), len);
        assert_eq!((relayed.carried, relayed.unread), (None, 1));
    }

    // A read too large to join is held whole beside the batch.
    let large = data(H3_UPLOAD_BATCH_MAX_BYTES * 4, 1);
    let relayed = relay(
        Bytes::from_static(b"x"),
        std::slice::from_ref(&large),
        None,
        0,
    );
    assert_eq!(relayed.sent.chunk(), b"x");
    assert_eq!(relayed.carried, Some(large));
}

#[test]
fn tiny_chunks_fill_a_batch_by_count() {
    let reads = vec![data(1, 1); 64];
    let relayed = relay(Bytes::from_static(b"x"), &reads, None, 0);
    assert_eq!(relayed.sent.remaining(), H3_UPLOAD_BATCH_MAX_CHUNKS);
    assert_eq!(relayed.carried, None);
    assert_eq!(relayed.unread, 64 - (H3_UPLOAD_BATCH_MAX_CHUNKS - 1));
}

#[test]
fn an_overrun_ends_the_batch_before_any_of_its_bytes_and_is_not_accounted() {
    for (case, declared, max_body_bytes) in [
        ("declared content-length", Some(2_500), 0),
        ("request-body ceiling", None, 2_500),
    ] {
        let relayed = relay(
            Bytes::from(vec![0u8; 1_000]),
            &[data(1_000, 1), data(1_000, 2), data(1_000, 3)],
            declared,
            max_body_bytes,
        );
        assert_eq!(relayed.sent.remaining(), 2_000, "{case}");
        assert!(
            !relayed.sent.chunk().contains(&2),
            "{case}: the overrun was batched"
        );
        // Handed back whole, so the loop's own check refuses it and answers.
        assert_eq!(relayed.carried, Some(data(1_000, 2)), "{case}");
        assert_eq!(relayed.unread, 1, "{case}: read past the violation");
        assert_eq!(relayed.total, 2_000, "{case}: the overrun was accounted");
    }

    // Exactly the declared length is not an overrun.
    let relayed = relay(
        Bytes::from(vec![0u8; 1_000]),
        &[data(1_000, 1), Read::End],
        Some(2_000),
        2_000,
    );
    assert_eq!(relayed.sent.remaining(), 2_000);
    assert_eq!(relayed.carried, Some(Read::End));
}

#[test]
fn an_end_or_a_reset_behind_ready_chunks_is_carried_past_the_batch() {
    for end in [Read::End, Read::Reset] {
        let relayed = relay(
            Bytes::from_static(b"valid "),
            &[Read::Data(Bytes::from_static(b"bytes")), end.clone()],
            None,
            0,
        );
        assert_eq!(relayed.sent.chunk(), b"valid bytes", "{end:?}");
        assert_eq!(relayed.carried, Some(end));
    }
}

#[test]
fn an_empty_chunk_ends_the_batch() {
    // A flood of empty DATA frames must not hold back the bytes before it, and
    // the loop checks the upload bound for each one.
    let relayed = relay(Bytes::from_static(b"x"), &[data(0, 0), data(1, 1)], None, 0);
    assert_eq!(relayed.sent.chunk(), b"x");
    assert_eq!(relayed.carried, Some(data(0, 0)));
    assert_eq!(relayed.unread, 1);
}

// ────────────────────────────────────────────────────────────────────────────
// A batch behaves like the separate sends it replaces
// ────────────────────────────────────────────────────────────────────────────

/// The write timeout of every plain upload below.
const WRITE_TIMEOUT_MS: u64 = 400;
/// Six gRPC messages of 400 bytes, in eight chunks of 300: most messages span
/// two chunks.
const MESSAGE: usize = 400;
const CHUNK: usize = 300;
const BODY: usize = 6 * MESSAGE;

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

fn grpc_chunks() -> VecDeque<Bytes> {
    let mut message = vec![0u8; MESSAGE];
    message[1..5].copy_from_slice(&((MESSAGE - 5) as u32).to_be_bytes());
    let body = Bytes::from(message.repeat(BODY / MESSAGE));
    (0..BODY)
        .step_by(CHUNK)
        .map(|start| body.slice(start..start + CHUNK))
        .collect()
}

/// What the backend's stream does once the grants of a [`Script`] are used up.
#[derive(Clone, Copy, Debug)]
enum Then {
    /// It accepts nothing more.
    Stalls,
    /// It fails the write, as after a STOP_SENDING.
    Stops,
}

#[derive(Clone, Copy, Debug)]
struct Script {
    /// Each grant arrives that long after the credit before it was used up, and
    /// lets the stream accept that many more bytes.
    grants: &'static [(u64, usize)],
    then: Then,
    /// The absolute bound of the whole upload (`0` = none).
    upload_timeout_ms: u64,
    credential_expires_ms: Option<u64>,
    /// When the request is cancelled.
    cancelled_ms: Option<u64>,
}

impl Script {
    const fn new(grants: &'static [(u64, usize)], then: Then) -> Self {
        Self {
            grants,
            then,
            upload_timeout_ms: 0,
            credential_expires_ms: None,
            cancelled_ms: None,
        }
    }
}

struct BackendStream {
    grants: VecDeque<(u64, usize)>,
    then: Then,
    credit: usize,
}

impl BackendStream {
    async fn send(&mut self, mut data: H3BackendData) -> std::io::Result<()> {
        while data.has_remaining() {
            let accepted = self.credit.min(data.remaining());
            data.advance(accepted);
            self.credit -= accepted;
            if !data.has_remaining() {
                break;
            }
            match (self.grants.pop_front(), self.then) {
                (Some((after, bytes)), _) => {
                    tokio::time::sleep(ms(after)).await;
                    self.credit += bytes;
                }
                (None, Then::Stalls) => std::future::pending().await,
                (None, Then::Stops) => return Err(std::io::Error::other("STOP_SENDING")),
            }
        }
        Ok(())
    }
}

/// The two ways an upload writes its batches.
#[derive(Clone, Copy, Debug)]
enum Relay {
    /// Under the write timeout and the upload's absolute bounds.
    Plain,
    /// The gRPC pump, which arms no write timeout.
    GrpcPump,
}

/// How an upload ended (`None`: cancelled), when, and what was accounted.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Outcome {
    end: Option<UploadEnd>,
    after_ms: u64,
    bytes: u64,
    messages: u64,
}

async fn upload(relay: Relay, script: Script, batched: bool) -> Outcome {
    let started = Instant::now();
    let auth = script.credential_expires_ms.map(|after| {
        (
            StreamAuthDeadline {
                at: started + ms(after),
                termination: StreamAuthTermination::CredentialExpired,
            },
            StreamAuthProtocolFamily::Http,
            StreamAuthTerminationLatch::default(),
        )
    });
    let mut chunks = grpc_chunks();
    let batches: Vec<H3UploadBatch> = if batched {
        let mut batch = H3UploadBatch::new(chunks.pop_front().expect("a first chunk"));
        let carried = batch.top_up(|| chunks.pop_front(), |read, _| Ok(read));
        assert_eq!((carried, chunks.len()), (None, 0), "one batch holds it all");
        vec![batch]
    } else {
        chunks.into_iter().map(H3UploadBatch::new).collect()
    };

    let bytes = AtomicU64::new(0);
    let messages = Arc::new(AtomicU64::new(0));
    let sends = async {
        let tap = GrpcMessageTap::new(messages.clone(), GrpcMessageFraming::Native);
        let mut account = H3UploadAccount::new(&bytes, Some(tap));
        let mut stream = BackendStream {
            grants: script.grants.iter().copied().collect(),
            then: script.then,
            credit: 0,
        };
        for batch in batches {
            let (data, sending) = account.begin(batch);
            let write = stream.send(data);
            let end = match relay {
                Relay::Plain => {
                    await_native_h3_upload_write_for_test(
                        None,
                        auth.as_ref(),
                        // What is left of the upload's one absolute bound.
                        script
                            .upload_timeout_ms
                            .saturating_sub(started.elapsed().as_millis() as u64),
                        WRITE_TIMEOUT_MS,
                        sending,
                        write,
                    )
                    .await
                }
                Relay::GrpcPump => match sending.settle_during(write).await {
                    Ok(()) => UploadEnd::Relayed,
                    Err(_) => UploadEnd::Other,
                },
            };
            if end != UploadEnd::Relayed {
                return end;
            }
        }
        UploadEnd::Relayed
    };
    let end = match script.cancelled_ms {
        Some(after) => tokio::time::timeout(ms(after), sends).await.ok(),
        None => Some(sends.await),
    };
    Outcome {
        end,
        after_ms: started.elapsed().as_millis() as u64,
        bytes: bytes.into_inner(),
        messages: messages.load(Ordering::Acquire),
    }
}

/// Run `script` over one batch and over its chunks one by one: both must end as
/// `end` after about `after_ms`, with `bytes` and `messages` accounted.
async fn assert_batch_equals_separate_sends(
    case: &str,
    relay: Relay,
    script: Script,
    end: Option<UploadEnd>,
    after_ms: u64,
    (bytes, messages): (usize, u64),
) {
    let separate = upload(relay, script, false).await;
    let batch = upload(relay, script, true).await;
    for (sends, outcome) in [("separate sends", &separate), ("one batch", &batch)] {
        assert!(
            outcome.end == end
                && (after_ms..=after_ms + 5).contains(&outcome.after_ms)
                && (outcome.bytes, outcome.messages) == (bytes as u64, messages),
            "{case}, {relay:?}, {sends}: {outcome:?}, expected {end:?} after {after_ms}ms \
             with {bytes} bytes and {messages} messages"
        );
    }
}

/// The backend accepts 1000 bytes, which end inside the fourth chunk: three
/// chunks are complete, and they hold two complete messages.
const CUT: &[(u64, usize)] = &[(0, 1_000)];
const CUT_ACCOUNT: (usize, u64) = (3 * CHUNK, 2);
/// The backend accepts one chunk's worth of bytes every 300ms.
const STEADY: &[(u64, usize)] = &[(300, CHUNK); BODY / CHUNK];
/// The backend accepts a third of that.
const TRICKLE: &[(u64, usize)] = &[(300, CHUNK / 3); 3 * BODY / CHUNK];
/// The backend stops accepting in the middle of the second chunk.
const STALL: &[(u64, usize)] = &[(300, CHUNK), (300, CHUNK / 2)];

#[tokio::test(start_paused = true)]
async fn a_batch_the_backend_stops_partway_accounts_its_complete_chunks() {
    for relay in [Relay::Plain, Relay::GrpcPump] {
        assert_batch_equals_separate_sends(
            "STOP_SENDING",
            relay,
            Script::new(CUT, Then::Stops),
            Some(UploadEnd::Other),
            0,
            CUT_ACCOUNT,
        )
        .await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_batch_cancelled_partway_accounts_its_complete_chunks() {
    for relay in [Relay::Plain, Relay::GrpcPump] {
        let script = Script {
            cancelled_ms: Some(200),
            ..Script::new(CUT, Then::Stalls)
        };
        assert_batch_equals_separate_sends("cancelled", relay, script, None, 200, CUT_ACCOUNT)
            .await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_batch_the_write_timeout_cuts_accounts_its_complete_chunks() {
    assert_batch_equals_separate_sends(
        "write timeout",
        Relay::Plain,
        Script::new(CUT, Then::Stalls),
        Some(UploadEnd::BackendTimeout),
        WRITE_TIMEOUT_MS,
        CUT_ACCOUNT,
    )
    .await;
}

/// `backend_write_timeout_ms` bounds each original chunk: it is neither spent on
/// the batch as a whole nor restarted by every byte.
#[tokio::test(start_paused = true)]
async fn the_write_timeout_restarts_for_each_chunk_of_a_batch() {
    // Slow but steady: far past the timeout in total, never for one chunk.
    assert_batch_equals_separate_sends(
        "a chunk every 300ms",
        Relay::Plain,
        Script::new(STEADY, Then::Stalls),
        Some(UploadEnd::Relayed),
        2_400,
        (BODY, 6),
    )
    .await;
    // Bytes that do not complete a chunk in time do not extend it.
    assert_batch_equals_separate_sends(
        "a third of a chunk every 300ms",
        Relay::Plain,
        Script::new(TRICKLE, Then::Stalls),
        Some(UploadEnd::BackendTimeout),
        WRITE_TIMEOUT_MS,
        (0, 0),
    )
    .await;
    assert_batch_equals_separate_sends(
        "a stall in the second chunk",
        Relay::Plain,
        Script::new(STALL, Then::Stalls),
        Some(UploadEnd::BackendTimeout),
        300 + WRITE_TIMEOUT_MS,
        (CHUNK, 0),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn progress_within_a_batch_extends_no_absolute_bound() {
    let steady = Script {
        upload_timeout_ms: 1_000,
        ..Script::new(STEADY, Then::Stalls)
    };
    assert_batch_equals_separate_sends(
        "response-header bound",
        Relay::Plain,
        steady,
        Some(UploadEnd::BackendTimeout),
        1_000,
        (3 * CHUNK, 2),
    )
    .await;
    assert_batch_equals_separate_sends(
        "credential expiry",
        Relay::Plain,
        Script {
            credential_expires_ms: Some(700),
            ..steady
        },
        Some(UploadEnd::AuthorizationLifetime),
        700,
        (2 * CHUNK, 1),
    )
    .await;
}
